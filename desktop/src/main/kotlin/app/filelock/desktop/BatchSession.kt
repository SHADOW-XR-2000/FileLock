package app.filelock.desktop

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.filelock.core.FileCryptoSession
import app.filelock.core.Mode
import app.filelock.core.describeError
import app.filelock.core.batch.BatchOptions
import app.filelock.core.batch.BatchProcessor
import app.filelock.core.batch.BatchProgress
import app.filelock.core.batch.ConflictPolicy
import app.filelock.core.batch.FilePlanner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.nio.file.AccessDeniedException
import java.nio.file.FileSystemException
import java.nio.file.NoSuchFileException
import java.nio.file.Path

sealed interface UiState {
    data object Idle : UiState

    /** Идёт обход папок и подготовка очереди. */
    data object Planning : UiState

    data class Working(val progress: BatchProgress) : UiState

    data class Finished(val progress: BatchProgress) : UiState

    data class Failure(val message: String) : UiState
}

/** Запускает пачку в фоне и публикует состояние для интерфейса. */
class BatchSession(private val scope: CoroutineScope) {
    var state: UiState by mutableStateOf(UiState.Idle)
        private set

    @Volatile
    private var cancelRequested = false

    val isBusy: Boolean get() = state is UiState.Planning || state is UiState.Working

    fun reset() {
        if (!isBusy) state = UiState.Idle
    }

    fun fail(message: String) {
        if (!isBusy) state = UiState.Failure(message)
    }

    fun cancel() {
        cancelRequested = true
    }

    fun close() {
        cancelRequested = true
        scope.cancel()
    }

    /** [password] очищается после использования. */
    fun start(mode: Mode, sources: List<Path>, outputDir: Path?, policy: ConflictPolicy, password: CharArray) {
        if (isBusy) {
            password.fill('\u0000')
            return
        }
        cancelRequested = false
        state = UiState.Planning

        scope.launch {
            try {
                val cancelled = { cancelRequested || !isActive }
                val plan = FilePlanner.plan(mode, sources, outputDir, policy, cancelled)
                when {
                    cancelled() -> state = UiState.Idle
                    plan.problem != null -> state = UiState.Failure(plan.problem!!)
                    plan.jobs.isEmpty() -> state = UiState.Failure("Не найдено файлов для обработки.")
                    else -> FileCryptoSession(password).use { session ->
                        val result = BatchProcessor.run(
                            mode = mode,
                            jobs = plan.jobs,
                            session = session,
                            options = BatchOptions(),
                            describe = this@BatchSession::describe,
                            isCancelled = cancelled,
                            onProgress = { state = UiState.Working(it) },
                        )
                        state = UiState.Finished(result)
                    }
                }
            } catch (t: Throwable) {
                state = UiState.Failure(describe(t))
            } finally {
                password.fill('\u0000')
            }
        }
    }

    private fun describe(e: Throwable): String = when (e) {
        is AccessDeniedException -> "Нет доступа к файлу или папке: ${e.file}"
        is NoSuchFileException -> "Файл не найден: ${e.file}"
        is FileSystemException -> "Ошибка файловой системы: ${e.reason ?: e.message}"
        else -> describeError(e)
    }
}
