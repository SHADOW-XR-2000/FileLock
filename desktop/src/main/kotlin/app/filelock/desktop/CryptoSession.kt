package app.filelock.desktop

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.filelock.core.FileCrypto
import app.filelock.core.FileCryptoException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.concurrent.CancellationException

enum class Mode { Encrypt, Decrypt }

sealed interface UiState {
    data object Idle : UiState

    /** progress == null: размер неизвестен или идёт расчёт ключа (Argon2 ещё работает). */
    data class Working(val progress: Float?) : UiState

    data class Success(val message: String, val output: File) : UiState

    data class Failure(val message: String) : UiState
}

/**
 * Запускает шифрование/расшифровку в фоне и публикует состояние для интерфейса.
 * Результат пишется во временный файл рядом с целевым и переименовывается только после успеха,
 * поэтому при ошибке, неверном пароле или отмене на диске не остаётся обрезанного файла.
 */
class CryptoSession(private val scope: CoroutineScope) {
    var state: UiState by mutableStateOf(UiState.Idle)
        private set

    private var job: Job? = null

    fun reset() {
        if (state !is UiState.Working) state = UiState.Idle
    }

    fun fail(message: String) {
        if (state !is UiState.Working) state = UiState.Failure(message)
    }

    fun cancel() {
        job?.cancel()
    }

    fun close() {
        scope.cancel()
    }

    /** [password] очищается после использования. */
    fun start(mode: Mode, source: File, target: File, password: CharArray) {
        if (state is UiState.Working) {
            password.fill('\u0000')
            return
        }
        state = UiState.Working(null)
        val total = source.length()

        job = scope.launch {
            var tmp: Path? = null
            try {
                val temp = Files.createTempFile(target.absoluteFile.parentFile.toPath(), ".filelock-", ".part")
                tmp = temp

                val onProgress: (Long) -> Unit = { done ->
                    if (total > 0) {
                        state = UiState.Working((done.toDouble() / total).toFloat().coerceIn(0f, 1f))
                    }
                }
                FileInputStream(source).use { input ->
                    FileOutputStream(temp.toFile()).use { output ->
                        when (mode) {
                            Mode.Encrypt -> FileCrypto.encrypt(
                                input, output, password,
                                isCancelled = { !isActive }, onProgress = onProgress,
                            )
                            Mode.Decrypt -> FileCrypto.decrypt(
                                input, output, password,
                                isCancelled = { !isActive }, onProgress = onProgress,
                            )
                        }
                    }
                }
                Files.move(temp, target.toPath(), StandardCopyOption.REPLACE_EXISTING)
                state = UiState.Success(
                    message = if (mode == Mode.Encrypt) "Файл зашифрован." else "Файл расшифрован.",
                    output = target,
                )
            } catch (e: CancellationException) {
                discard(tmp)
                state = UiState.Idle
            } catch (e: Throwable) {
                discard(tmp)
                state = UiState.Failure(describe(e))
            } finally {
                password.fill('\u0000')
            }
        }
    }

    private fun discard(tmp: Path?) {
        if (tmp != null) runCatching { Files.deleteIfExists(tmp) }
    }

    private fun describe(e: Throwable): String = when (e) {
        is FileCryptoException -> e.message ?: "Ошибка шифрования."
        is OutOfMemoryError -> "Не хватило памяти для расчёта ключа."
        is AccessDeniedException -> "Нет доступа к файлу или папке: ${e.file}"
        is IOException -> "Ошибка чтения или записи: ${e.message ?: e.javaClass.simpleName}"
        else -> "Непредвиденная ошибка: ${e.message ?: e.javaClass.simpleName}"
    }
}
