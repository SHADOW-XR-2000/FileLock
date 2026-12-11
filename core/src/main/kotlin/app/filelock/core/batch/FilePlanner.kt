package app.filelock.core.batch

import app.filelock.core.FileNames
import app.filelock.core.Mode
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.FileStore
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes

/** Что делать, если файл результата уже существует. */
enum class ConflictPolicy {
    /** Не трогать существующий файл, исходный пропустить. */
    Skip,

    /** Заменить существующий файл (только после успешной обработки, через временный файл). */
    Overwrite,

    /** Сохранить рядом под именем «имя (1).расширение». */
    Rename,
}

class FilePlan(
    val jobs: List<BatchJob>,
    /** Сумма размеров файлов, которые действительно будут обработаны. */
    val totalBytes: Long,
    /** Если не null, запускать нельзя (например, не хватает места). Текст можно показать пользователю. */
    val problem: String?,
)

/**
 * Превращает выбранные файлы и папки в очередь заданий для обычной файловой системы (Windows, Linux, macOS).
 *
 *  - Папки обходятся рекурсивно, символические ссылки не разворачиваются.
 *  - Результат пишется во временный файл рядом с целью и переименовывается только после успеха.
 *  - Если указана [outputDir], структура папок повторяется внутри неё (имя выбранной папки сохраняется).
 *    Иначе результат лежит рядом с исходным файлом.
 *  - Файлы, найденные внутри папок, фильтруются по режиму: при шифровании пропускаются уже .flk,
 *    при расшифровке пропускаются не .flk. Файлы, выбранные явно, обрабатываются всегда.
 */
object FilePlanner {

    fun plan(
        mode: Mode,
        sources: List<Path>,
        outputDir: Path?,
        policy: ConflictPolicy,
        isCancelled: () -> Boolean = { false },
    ): FilePlan {
        val items = LinkedHashMap<Path, Item>()
        for (source in sources) {
            if (isCancelled()) break
            val absolute = source.toAbsolutePath().normalize()
            if (Files.isDirectory(absolute)) {
                val root = absolute.parent ?: absolute
                Files.walkFileTree(
                    absolute,
                    object : SimpleFileVisitor<Path>() {
                        override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                            if (isCancelled()) return FileVisitResult.TERMINATE
                            if (attrs.isRegularFile) items.putIfAbsent(file, Item(file, root.relativize(file), true, null))
                            return FileVisitResult.CONTINUE
                        }

                        override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
                            items.putIfAbsent(file, Item(file, root.relativize(file), true, exc))
                            return FileVisitResult.CONTINUE
                        }
                    },
                )
            } else {
                items.putIfAbsent(absolute, Item(absolute, absolute.fileName ?: absolute, false, null))
            }
        }

        val targets = Targets(policy)
        val jobs = ArrayList<BatchJob>(items.size)
        val needByStore = HashMap<String, Long>()
        val storeByKey = HashMap<String, FileStore>()
        var totalBytes = 0L
        val outputStore = outputDir?.let { storeOf(it) }

        for (item in items.values) {
            val label = item.relative.toString()
            val name = item.file.fileName.toString()
            val isFlk = name.endsWith(".${FILE_EXTENSION}", ignoreCase = true)
            val error = item.error
            when {
                error != null -> jobs += BatchJob(label, -1) { throw error }
                item.fromFolder && mode == Mode.Encrypt && isFlk -> jobs += skipJob(label, "уже зашифрован (.flk)")
                item.fromFolder && mode == Mode.Decrypt && !isFlk -> jobs += skipJob(label, "не файл .flk")
                else -> {
                    val size = try {
                        Files.size(item.file)
                    } catch (e: IOException) {
                        -1L
                    }
                    val outName = if (mode == Mode.Encrypt) FileNames.encryptedName(name) else FileNames.decryptedName(name)
                    val desired = if (outputDir != null) {
                        val parent = item.relative.parent
                        if (parent != null) outputDir.resolve(parent).resolve(outName) else outputDir.resolve(outName)
                    } else {
                        item.file.resolveSibling(outName)
                    }
                    val source = item.file
                    jobs += BatchJob(label, size) { open(source, desired, targets, policy) }

                    if (size > 0) {
                        totalBytes += size
                        val store = outputStore ?: item.file.parent?.let { storeOf(it) }
                        if (store != null) {
                            val key = store.toString()
                            storeByKey[key] = store
                            needByStore[key] = (needByStore[key] ?: 0L) + size
                        }
                    }
                }
            }
        }

        return FilePlan(jobs, totalBytes, spaceProblem(needByStore, storeByKey))
    }

    private fun skipJob(label: String, reason: String) = BatchJob(label, 0) { throw SkipFileException(reason) }

    private fun open(source: Path, desired: Path, targets: Targets, policy: ConflictPolicy): JobIo {
        val target = targets.claim(desired, source)
            ?: throw SkipFileException("результат уже существует: ${desired.fileName}")
        val directory = target.parent ?: throw IOException("Некуда сохранять: $target")
        Files.createDirectories(directory)
        val temp = Files.createTempFile(directory, ".filelock-", ".part")
        var input: InputStream? = null
        var output: OutputStream? = null
        try {
            input = FileInputStream(source.toFile())
            output = FileOutputStream(temp.toFile())
            return PathJobIo(input, output, temp, target, replace = policy == ConflictPolicy.Overwrite)
        } catch (t: Throwable) {
            runCatching { input?.close() }
            runCatching { output?.close() }
            runCatching { Files.deleteIfExists(temp) }
            throw t
        }
    }

    private fun storeOf(path: Path): FileStore? {
        var probe: Path? = path.toAbsolutePath()
        while (probe != null && !Files.exists(probe)) probe = probe.parent
        return probe?.let { runCatching { Files.getFileStore(it) }.getOrNull() }
    }

    private fun spaceProblem(need: Map<String, Long>, stores: Map<String, FileStore>): String? {
        for ((key, bytes) in need) {
            val usable = runCatching { stores.getValue(key).usableSpace }.getOrNull() ?: continue
            if (bytes + MARGIN_BYTES > usable) {
                return "Недостаточно места на диске $key: нужно примерно ${FileNames.humanSize(bytes)}, " +
                    "свободно ${FileNames.humanSize(usable)}."
            }
        }
        return null
    }

    private const val FILE_EXTENSION = "flk"
    private const val MARGIN_BYTES = 1L shl 20

    private class Item(val file: Path, val relative: Path, val fromFolder: Boolean, val error: IOException?)

    /** Выдаёт имена результатов без гонок между рабочими потоками. */
    private class Targets(private val policy: ConflictPolicy) {
        private val reserved = HashSet<Path>()

        @Synchronized
        fun claim(desired: Path, source: Path): Path? {
            fun taken(p: Path) = p in reserved || p == source || Files.exists(p, LinkOption.NOFOLLOW_LINKS)

            val chosen: Path = when (policy) {
                ConflictPolicy.Skip -> if (taken(desired)) return null else desired
                // Перезапись допустима только для файла на диске; два задания с одним именем результата
                // перезаписывать друг друга не должны, иначе результат первого пропадёт.
                ConflictPolicy.Overwrite -> if (desired in reserved || desired == source) numbered(desired, ::taken) else desired
                ConflictPolicy.Rename -> if (!taken(desired)) desired else numbered(desired, ::taken)
            }
            reserved.add(chosen)
            return chosen
        }

        private fun numbered(desired: Path, taken: (Path) -> Boolean): Path {
            val name = desired.fileName.toString()
            val dot = name.lastIndexOf('.')
            for (n in 1..100_000) {
                val candidateName = if (dot > 0) {
                    name.substring(0, dot) + " ($n)" + name.substring(dot)
                } else {
                    "$name ($n)"
                }
                val candidate = desired.resolveSibling(candidateName)
                if (!taken(candidate)) return candidate
            }
            throw IOException("Не удалось подобрать свободное имя для $desired")
        }
    }

    private class PathJobIo(
        override val input: InputStream,
        override val output: OutputStream,
        private val temp: Path,
        private val target: Path,
        private val replace: Boolean,
    ) : JobIo {
        override fun commit() {
            output.close()
            input.close()
            if (replace) Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING) else Files.move(temp, target)
        }

        override fun abort() {
            runCatching { output.close() }
            runCatching { input.close() }
            runCatching { Files.deleteIfExists(temp) }
        }
    }
}
