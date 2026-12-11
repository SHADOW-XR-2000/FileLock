package app.filelock.core

import app.filelock.core.batch.BatchOptions
import app.filelock.core.batch.BatchProcessor
import app.filelock.core.batch.BatchProgress
import app.filelock.core.batch.ConflictPolicy
import app.filelock.core.batch.FilePlanner
import app.filelock.core.batch.NameAllocator
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Random
import java.util.concurrent.atomic.AtomicInteger
import kotlin.io.path.createDirectories
import kotlin.io.path.exists
import kotlin.io.path.name
import kotlin.io.path.readBytes
import kotlin.io.path.writeBytes

class BatchTest {
    private lateinit var root: Path

    private val counting = AtomicInteger()
    private val deriver = KeyDeriver { password, salt, _ ->
        counting.incrementAndGet()
        MessageDigest.getInstance("SHA-256").apply {
            update(salt)
            update(String(password).toByteArray(Charsets.UTF_8))
        }.digest()
    }
    private val params = KdfParams(memoryKiB = 1024, iterations = 1, parallelism = 1)
    private val password = "batch password".toCharArray()

    // Маленький порог, чтобы часть файлов шла через многопоточный конвейер, часть параллельно друг другу.
    private val options = BatchOptions(cryptoThreads = 3, smallFileWorkers = 3, largeFileThreshold = 256 * 1024, chunkSize = 64 * 1024)

    @Before
    fun setUp() {
        root = Files.createTempDirectory("filelock-test")
    }

    @After
    fun tearDown() {
        root.toFile().deleteRecursively()
    }

    private fun bytes(size: Int, seed: Long) = ByteArray(size).also { Random(seed).nextBytes(it) }

    private fun write(relative: String, data: ByteArray): Path {
        val p = root.resolve(relative)
        p.parent.createDirectories()
        p.writeBytes(data)
        return p
    }

    /** Относительный путь → содержимое, без временных файлов. */
    private fun snapshot(dir: Path): Map<String, List<Byte>> =
        Files.walk(dir).use { stream ->
            stream.filter { Files.isRegularFile(it) }
                .toList()
                .associate { dir.relativize(it).toString().replace('\\', '/') to it.readBytes().toList() }
        }

    private fun run(
        mode: Mode,
        sources: List<Path>,
        out: Path?,
        policy: ConflictPolicy = ConflictPolicy.Skip,
        pw: CharArray = password,
        cancelAfterCalls: Int = Int.MAX_VALUE,
    ): BatchProgress {
        val plan = FilePlanner.plan(mode, sources, out, policy)
        assertNull(plan.problem, plan.problem)
        var calls = 0
        return FileCryptoSession(pw, params, deriver).use { session ->
            BatchProcessor.run(mode, plan.jobs, session, options, isCancelled = { ++calls > cancelAfterCalls })
        }
    }

    private fun sampleTree(): Path {
        write("src/a.txt", "hello".toByteArray())
        write("src/empty.dat", ByteArray(0))
        write("src/sub/b.bin", bytes(1_500_000, 1))      // большой: многопоточный конвейер
        write("src/sub/c.bin", bytes(40_000, 2))
        write("src/sub/deep/d.bin", bytes(300_000, 3))   // чуть больше порога
        for (i in 0 until 12) write("src/many/f$i.txt", bytes(1000 + i * 100, 100L + i))
        return root.resolve("src")
    }

    @Test
    fun folderRoundTripPreservesStructureAndContent() {
        val src = sampleTree()
        val out = root.resolve("enc")
        val enc = run(Mode.Encrypt, listOf(src), out)
        assertEquals(17, enc.totalFiles)
        assertEquals(17, enc.doneFiles)
        assertEquals(0, enc.failedFiles)
        assertTrue(enc.finished)
        assertTrue(out.resolve("src/sub/b.bin.flk").exists())
        assertTrue(out.resolve("src/many/f3.txt.flk").exists())
        assertTrue(out.resolve("src/empty.dat.flk").exists())

        val dec = root.resolve("dec")
        val res = run(Mode.Decrypt, listOf(out.resolve("src")), dec)
        assertEquals(17, res.doneFiles)
        assertEquals(snapshot(src), snapshot(dec.resolve("src")))
    }

    @Test
    fun argonRunsOncePerBatchEvenWithManyFilesAndThreads() {
        val src = sampleTree()
        run(Mode.Encrypt, listOf(src), root.resolve("enc"))
        assertEquals("шифрование 17 файлов", 1, counting.get())
        counting.set(0)
        run(Mode.Decrypt, listOf(root.resolve("enc/src")), root.resolve("dec"))
        assertEquals("расшифровка 17 файлов", 1, counting.get())
    }

    @Test
    fun noTemporaryFilesAreLeftBehind() {
        val src = sampleTree()
        run(Mode.Encrypt, listOf(src), root.resolve("enc"))
        val leftovers = Files.walk(root).use { s -> s.filter { it.name.endsWith(".part") }.toList() }
        assertTrue(leftovers.toString(), leftovers.isEmpty())
    }

    @Test
    fun outputNextToSourceWhenNoOutputFolder() {
        val a = write("docs/a.txt", bytes(500, 5))
        val res = run(Mode.Encrypt, listOf(a), null)
        assertEquals(1, res.doneFiles)
        assertTrue(root.resolve("docs/a.txt.flk").exists())
        // и обратно рядом: исходный a.txt заменяется политикой Overwrite
        a.toFile().delete()
        run(Mode.Decrypt, listOf(root.resolve("docs/a.txt.flk")), null)
        assertArrayEquals(bytes(500, 5), a.readBytes())
    }

    @Test
    fun oneBadFileDoesNotStopTheRestAndLeavesNoOutput() {
        val src = sampleTree()
        val enc = root.resolve("enc")
        run(Mode.Encrypt, listOf(src), enc)

        val victim = enc.resolve("src/sub/c.bin.flk")
        val data = victim.readBytes()
        data[data.size / 2] = (data[data.size / 2].toInt() xor 1).toByte()
        victim.writeBytes(data)
        // и посторонний файл с расширением .flk
        enc.resolve("src/fake.flk").writeBytes(bytes(300, 9))

        val dec = root.resolve("dec")
        val res = run(Mode.Decrypt, listOf(enc.resolve("src")), dec)
        assertEquals(16, res.doneFiles)
        assertEquals(2, res.failedFiles)
        assertEquals(listOf("src/fake.flk", "src/sub/c.bin.flk"), res.failures.map { it.label.replace('\\', '/') }.sorted())
        assertFalse(dec.resolve("src/sub/c.bin").exists())
        assertFalse(dec.resolve("src/fake").exists())
        assertTrue(dec.resolve("src/sub/b.bin").exists())
        val leftovers = Files.walk(root).use { s -> s.filter { it.name.endsWith(".part") }.toList() }
        assertTrue(leftovers.toString(), leftovers.isEmpty())
    }

    @Test
    fun wrongPasswordFailsEveryFileWithAClearMessage() {
        val src = sampleTree()
        run(Mode.Encrypt, listOf(src), root.resolve("enc"))
        val res = run(Mode.Decrypt, listOf(root.resolve("enc/src")), root.resolve("dec"), pw = "wrong".toCharArray())
        assertEquals(0, res.doneFiles)
        assertEquals(17, res.failedFiles)
        assertTrue(res.failures.all { it.message == WrongPasswordOrCorruptedException().message })
        assertFalse(root.resolve("dec").exists() && Files.walk(root.resolve("dec")).use { s -> s.anyMatch { Files.isRegularFile(it) } })
    }

    @Test
    fun folderScanSkipsAlreadyEncryptedOnEncryptAndPlainOnDecrypt() {
        write("mix/a.txt", bytes(100, 1))
        write("mix/b.txt.flk", bytes(100, 2))
        val res = run(Mode.Encrypt, listOf(root.resolve("mix")), root.resolve("enc"))
        assertEquals(1, res.doneFiles)
        assertEquals(1, res.skippedFiles)
        assertTrue(res.skips.single().message.contains(".flk"))

        // при расшифровке из папки берутся только .flk
        val res2 = run(Mode.Decrypt, listOf(root.resolve("enc/mix")), root.resolve("dec"))
        assertEquals(1, res2.doneFiles)
        assertEquals(0, res2.skippedFiles)
        write("enc/mix/readme.txt", bytes(10, 3))
        val res3 = run(Mode.Decrypt, listOf(root.resolve("enc/mix")), root.resolve("dec2"))
        assertEquals(1, res3.doneFiles)
        assertEquals(1, res3.skippedFiles)
    }

    @Test
    fun explicitlyChosenFileIsProcessedWhateverItsExtension() {
        val a = write("x/a.txt", bytes(200, 4))
        run(Mode.Encrypt, listOf(a), root.resolve("enc"))
        val renamed = root.resolve("enc/secret.bin")
        Files.move(root.resolve("enc/a.txt.flk"), renamed)
        val res = run(Mode.Decrypt, listOf(renamed), root.resolve("dec"))
        assertEquals(1, res.doneFiles)
        assertArrayEquals(bytes(200, 4), root.resolve("dec/secret.bin.dec").readBytes())
    }

    @Test
    fun skipPolicyKeepsExistingResult() {
        val a = write("x/a.txt", bytes(300, 1))
        run(Mode.Encrypt, listOf(a), root.resolve("enc"))
        val target = root.resolve("enc/a.txt.flk")
        val before = target.readBytes()

        val res = run(Mode.Encrypt, listOf(a), root.resolve("enc"), ConflictPolicy.Skip)
        assertEquals(1, res.skippedFiles)
        assertEquals(0, res.doneFiles)
        assertArrayEquals(before, target.readBytes())
    }

    @Test
    fun renamePolicyKeepsBothAndNumbersTheNewOne() {
        val a = write("x/a.txt", bytes(300, 1))
        run(Mode.Encrypt, listOf(a), root.resolve("enc"))
        run(Mode.Encrypt, listOf(a), root.resolve("enc"), ConflictPolicy.Rename)
        run(Mode.Encrypt, listOf(a), root.resolve("enc"), ConflictPolicy.Rename)
        assertTrue(root.resolve("enc/a.txt.flk").exists())
        assertTrue(root.resolve("enc/a.txt (1).flk").exists())
        assertTrue(root.resolve("enc/a.txt (2).flk").exists())
    }

    @Test
    fun overwritePolicyReplacesOnlyAfterSuccess() {
        val a = write("x/a.txt", bytes(300, 1))
        run(Mode.Encrypt, listOf(a), root.resolve("enc"))
        val target = root.resolve("enc/a.txt.flk")
        val before = target.readBytes()
        val res = run(Mode.Encrypt, listOf(a), root.resolve("enc"), ConflictPolicy.Overwrite)
        assertEquals(1, res.doneFiles)
        assertNotEquals(before.toList(), target.readBytes().toList()) // новая соль → другой шифртекст
        assertEquals(1, Files.list(root.resolve("enc")).use { it.count() }.toInt())
    }

    @Test
    fun twoSourcesWithTheSameResultNameNeverOverwriteEachOther() {
        // x/a.txt и y/a.txt в одну папку без структуры → одинаковое имя результата
        val a = write("x/a.txt", bytes(300, 1))
        val b = write("y/a.txt", bytes(300, 2))
        val res = run(Mode.Encrypt, listOf(a, b), root.resolve("enc"), ConflictPolicy.Overwrite)
        assertEquals(2, res.doneFiles)
        val names = Files.list(root.resolve("enc")).use { s -> s.map { it.name }.toList().sorted() }
        assertEquals(listOf("a.txt (1).flk", "a.txt.flk"), names)
    }

    @Test
    fun duplicatedSourcesAreProcessedOnce() {
        val src = sampleTree()
        val res = run(Mode.Encrypt, listOf(src, src, src.resolve("a.txt"), src.resolve("sub")), root.resolve("enc"))
        assertEquals(17, res.totalFiles)
    }

    @Test
    fun cancellationStopsAndCleansUp() {
        val src = sampleTree()
        val res = run(Mode.Encrypt, listOf(src), root.resolve("enc"), cancelAfterCalls = 5)
        assertTrue(res.cancelled)
        assertTrue(res.handledFiles < 17)
        val leftovers = Files.walk(root).use { s -> s.filter { it.name.endsWith(".part") }.toList() }
        assertTrue(leftovers.toString(), leftovers.isEmpty())
    }

    @Test
    fun progressReachesTheEndEvenWhenSomeFilesFail() {
        val src = sampleTree()
        run(Mode.Encrypt, listOf(src), root.resolve("enc"))
        val seen = mutableListOf<BatchProgress>()
        val plan = FilePlanner.plan(Mode.Decrypt, listOf(root.resolve("enc/src")), root.resolve("dec"), ConflictPolicy.Skip)
        val last = FileCryptoSession("wrong".toCharArray(), params, deriver).use {
            BatchProcessor.run(Mode.Decrypt, plan.jobs, it, options, onProgress = { p -> seen += p })
        }
        assertEquals(1f, last.fraction, 0.0001f)
        assertTrue(seen.zipWithNext().all { (a, b) -> b.settledBytes >= a.settledBytes - 1 || b.finished })
        assertEquals(plan.totalBytes, last.totalBytes)
    }

    @Test
    fun missingSourceBecomesAFailureNotACrash() {
        val a = write("x/a.txt", bytes(100, 1))
        val ghost = root.resolve("x/ghost.txt")
        val res = run(Mode.Encrypt, listOf(a, ghost), root.resolve("enc"))
        assertEquals(1, res.doneFiles)
        assertEquals(1, res.failedFiles)
    }

    @Test
    fun nameAllocatorSkipsOrRenamesWithoutRegardToCase() {
        val skip = NameAllocator(listOf("A.txt.flk"), renameOnConflict = false)
        assertNull(skip.claim("a.TXT.flk"))
        assertEquals("b.txt.flk", skip.claim("b.txt.flk"))
        assertNull(skip.claim("B.txt.flk"))

        val rename = NameAllocator(listOf("a.txt.flk", "a.txt (1).flk"), renameOnConflict = true)
        assertEquals("a.txt (2).flk", rename.claim("a.txt.flk"))
        assertEquals("a.txt (3).flk", rename.claim("a.txt.flk"))
        assertEquals("noext (1)", NameAllocator(listOf("noext"), true).claim("noext"))
    }
}
