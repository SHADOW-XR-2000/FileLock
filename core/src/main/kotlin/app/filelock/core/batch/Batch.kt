package app.filelock.core.batch

import app.filelock.core.DIRECT_EXECUTOR
import app.filelock.core.FileCrypto
import app.filelock.core.FileCryptoSession
import app.filelock.core.Mode
import app.filelock.core.describeError
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** Открытые для работы вход и выход одного файла. Платформа сама решает, как хранить результат. */
interface JobIo {
    val input: InputStream
    val output: OutputStream

    /** Успех: закрыть потоки и зафиксировать результат (например, переименовать временный файл). */
    fun commit()

    /** Ошибка или отмена: закрыть потоки и убрать недописанный результат. Не должна бросать исключения. */
    fun abort()
}

/** Файл нужно пропустить, это не ошибка (например, результат уже существует). */
class SkipFileException(message: String) : Exception(message)

/**
 * Один файл очереди. [open] вызывается из рабочего потока непосредственно перед обработкой,
 * поэтому открытые файлы не копятся, пока очередь ждёт.
 *
 * @param label понятное имя для списка (обычно относительный путь).
 * @param size размер источника в байтах или -1, если неизвестен.
 */
class BatchJob(val label: String, val size: Long, val open: () -> JobIo)

class FileIssue(val label: String, val message: String)

data class BatchOptions(
    /** Потоков шифрования для одного большого файла. */
    val cryptoThreads: Int = Runtime.getRuntime().availableProcessors().coerceIn(1, 16),
    /** Сколько маленьких файлов обрабатывается одновременно. */
    val smallFileWorkers: Int = Runtime.getRuntime().availableProcessors().coerceIn(1, 4),
    /** Файлы от этого размера идут через многопоточный конвейер, меньшие обрабатываются параллельно друг другу. */
    val largeFileThreshold: Long = 8L * 1024 * 1024,
    val chunkSize: Int = FileCrypto.DEFAULT_CHUNK_SIZE,
)

/** Снимок состояния пачки. Безопасно читать из любого потока. */
class BatchProgress(
    val totalFiles: Int,
    val doneFiles: Int,
    val skippedFiles: Int,
    val failedFiles: Int,
    val totalBytes: Long,
    /** Байт реально обработано (для скорости). */
    val processedBytes: Long,
    /** Байт «закрыто»: обработанные плюс остаток пропущенных и упавших файлов (для полосы прогресса). */
    val settledBytes: Long,
    val activeFiles: List<String>,
    val elapsedMillis: Long,
    /** Ошибки по файлам (первые несколько сотен). */
    val failures: List<FileIssue>,
    /** Причины пропуска (первые несколько сотен). */
    val skips: List<FileIssue>,
    val finished: Boolean,
    val cancelled: Boolean,
) {
    val handledFiles: Int get() = doneFiles + skippedFiles + failedFiles

    /** Доля выполненной работы от 0 до 1. */
    val fraction: Float
        get() = when {
            totalBytes > 0 -> (settledBytes.toDouble() / totalBytes).toFloat().coerceIn(0f, 1f)
            totalFiles > 0 -> handledFiles.toFloat() / totalFiles
            else -> 1f
        }

    val bytesPerSecond: Double
        get() = if (elapsedMillis > 500) processedBytes * 1000.0 / elapsedMillis else 0.0

    /** Оставшееся время в секундах или null, если пока нельзя оценить. */
    val etaSeconds: Long?
        get() {
            val speed = bytesPerSecond
            val remaining = totalBytes - settledBytes
            return if (speed > 0 && remaining > 0) (remaining / speed).toLong() else null
        }
}

/**
 * Обработка очереди файлов одной сессией (пароль, Argon2 один раз на пачку).
 *
 * Стратегия:
 *  - маленькие файлы обрабатываются параллельно несколькими потоками, каждый файл целиком в своём потоке;
 *  - большие файлы идут по одному, и каждый шифруется блоками на всех ядрах (диск читается последовательно);
 *  - ошибка в одном файле не останавливает остальные: результат повреждённого файла удаляется,
 *    причина попадает в [BatchProgress.failures].
 */
object BatchProcessor {

    /**
     * Блокирует вызывающий поток до конца работы и возвращает итоговый снимок.
     * [onProgress] вызывается из рабочих потоков не чаще ~10 раз в секунду и один раз в конце.
     */
    fun run(
        mode: Mode,
        jobs: List<BatchJob>,
        session: FileCryptoSession,
        options: BatchOptions = BatchOptions(),
        describe: (Throwable) -> String = ::describeError,
        isCancelled: () -> Boolean = { false },
        onProgress: (BatchProgress) -> Unit = {},
    ): BatchProgress {
        val tracker = Tracker(jobs, onProgress)
        val small = ArrayList<Int>()
        val large = ArrayList<Int>()
        for ((i, job) in jobs.withIndex()) {
            if (job.size in 0 until options.largeFileThreshold) small += i else large += i
        }
        tracker.emit(force = true)

        var cryptoPool: ExecutorService? = null
        try {
            val runner = { index: Int, executor: Executor, inFlight: Int ->
                runOne(index, jobs[index], mode, session, options, executor, inFlight, describe, isCancelled, tracker)
            }

            if (small.isNotEmpty()) {
                val workers = minOf(options.smallFileWorkers.coerceAtLeast(1), small.size)
                if (workers == 1) {
                    for (index in small) {
                        if (isCancelled()) break
                        runner(index, DIRECT_EXECUTOR, 1)
                    }
                } else {
                    val pool = newPool(workers, "filelock-file")
                    try {
                        val next = AtomicInteger(0)
                        val futures = (0 until workers).map {
                            pool.submit(Runnable {
                                while (!isCancelled()) {
                                    val slot = next.getAndIncrement()
                                    if (slot >= small.size) break
                                    runner(small[slot], DIRECT_EXECUTOR, 1)
                                }
                            })
                        }
                        futures.forEach { it.get() }
                    } finally {
                        pool.shutdownNow()
                    }
                }
            }

            if (large.isNotEmpty() && !isCancelled()) {
                val threads = options.cryptoThreads.coerceAtLeast(1)
                if (threads > 1) cryptoPool = newPool(threads, "filelock-crypto")
                val executor: Executor = cryptoPool ?: DIRECT_EXECUTOR
                val inFlight = if (cryptoPool != null) threads * 2 else 1
                for (index in large) {
                    if (isCancelled()) break
                    runner(index, executor, inFlight)
                }
            }
        } finally {
            cryptoPool?.shutdownNow()
        }
        return tracker.finish(cancelled = isCancelled())
    }

    private fun runOne(
        index: Int,
        job: BatchJob,
        mode: Mode,
        session: FileCryptoSession,
        options: BatchOptions,
        executor: Executor,
        inFlight: Int,
        describe: (Throwable) -> String,
        isCancelled: () -> Boolean,
        tracker: Tracker,
    ) {
        tracker.begin(index, job)
        var io: JobIo? = null
        var consumed = 0L
        try {
            val opened = job.open()
            io = opened
            val onProgress: (Long) -> Unit = { done ->
                tracker.addBytes(done - consumed)
                consumed = done
            }
            when (mode) {
                Mode.Encrypt -> session.encrypt(
                    opened.input, opened.output, options.chunkSize, job.size,
                    executor, inFlight, isCancelled, onProgress,
                )
                Mode.Decrypt -> session.decrypt(
                    opened.input, opened.output,
                    executor, inFlight, isCancelled, onProgress,
                )
            }
            opened.commit()
            tracker.finishDone(index, job, consumed)
        } catch (e: SkipFileException) {
            io?.abort()
            tracker.finishSkipped(index, job, e.message ?: "пропущен", consumed)
        } catch (e: CancellationException) {
            io?.abort()
            tracker.finishCancelled(index)
        } catch (t: Throwable) {
            io?.abort()
            tracker.finishFailed(index, job, describe(t), consumed)
        }
    }

    private fun newPool(threads: Int, name: String): ExecutorService {
        val counter = AtomicInteger()
        return Executors.newFixedThreadPool(threads) { runnable ->
            Thread(runnable, "$name-${counter.incrementAndGet()}").apply { isDaemon = true }
        }
    }
}

private const val MAX_ISSUES = 300
private const val EMIT_INTERVAL_NANOS = 100_000_000L

private class Tracker(private val jobs: List<BatchJob>, private val listener: (BatchProgress) -> Unit) {
    private val startNanos = System.nanoTime()
    private val done = AtomicInteger()
    private val skipped = AtomicInteger()
    private val failed = AtomicInteger()
    private val processed = AtomicLong()
    private val leftover = AtomicLong()
    private val active = ConcurrentHashMap<Int, String>()
    private val failures = ArrayList<FileIssue>()
    private val skips = ArrayList<FileIssue>()
    private val lastEmit = AtomicLong(System.nanoTime() - 10 * EMIT_INTERVAL_NANOS)
    private val totalBytes: Long = jobs.fold(0L) { sum, job -> sum + maxOf(0L, job.size) }

    fun begin(index: Int, job: BatchJob) {
        active[index] = job.label
        emit(force = false)
    }

    fun addBytes(delta: Long) {
        if (delta > 0) processed.addAndGet(delta)
        emit(force = false)
    }

    fun finishDone(index: Int, job: BatchJob, consumed: Long) {
        done.incrementAndGet()
        settle(job, consumed)
        active.remove(index)
        emit(force = false)
    }

    fun finishSkipped(index: Int, job: BatchJob, reason: String, consumed: Long) {
        skipped.incrementAndGet()
        synchronized(skips) { if (skips.size < MAX_ISSUES) skips += FileIssue(job.label, reason) }
        settle(job, consumed)
        active.remove(index)
        emit(force = false)
    }

    fun finishFailed(index: Int, job: BatchJob, message: String, consumed: Long) {
        failed.incrementAndGet()
        synchronized(failures) { if (failures.size < MAX_ISSUES) failures += FileIssue(job.label, message) }
        settle(job, consumed)
        active.remove(index)
        emit(force = false)
    }

    fun finishCancelled(index: Int) {
        active.remove(index)
    }

    /** Остаток размера файла, который не был обработан, засчитывается в полосу прогресса. */
    private fun settle(job: BatchJob, consumed: Long) {
        val rest = job.size - consumed
        if (job.size > 0 && rest > 0) leftover.addAndGet(rest)
    }

    fun emit(force: Boolean) {
        val now = System.nanoTime()
        if (!force) {
            val last = lastEmit.get()
            if (now - last < EMIT_INTERVAL_NANOS || !lastEmit.compareAndSet(last, now)) return
        } else {
            lastEmit.set(now)
        }
        listener(snapshot(finished = false, cancelled = false))
    }

    fun finish(cancelled: Boolean): BatchProgress {
        val last = snapshot(finished = true, cancelled = cancelled)
        listener(last)
        return last
    }

    private fun snapshot(finished: Boolean, cancelled: Boolean): BatchProgress {
        val processedNow = processed.get()
        return BatchProgress(
            totalFiles = jobs.size,
            doneFiles = done.get(),
            skippedFiles = skipped.get(),
            failedFiles = failed.get(),
            totalBytes = totalBytes,
            processedBytes = processedNow,
            settledBytes = processedNow + leftover.get(),
            activeFiles = active.values.sorted().take(4),
            elapsedMillis = (System.nanoTime() - startNanos) / 1_000_000,
            failures = synchronized(failures) { failures.toList() },
            skips = synchronized(skips) { skips.toList() },
            finished = finished,
            cancelled = cancelled,
        )
    }
}
