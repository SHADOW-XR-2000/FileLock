package app.filelock.android

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import app.filelock.core.FileCrypto
import app.filelock.core.FileCryptoException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import java.util.concurrent.CancellationException

enum class Mode { Encrypt, Decrypt }

sealed interface UiState {
    data object Idle : UiState

    /** progress == null: размер неизвестен или идёт расчёт ключа (Argon2 ещё работает). */
    data class Working(val progress: Float?) : UiState

    data class Success(val message: String) : UiState

    data class Failure(val message: String) : UiState
}

/**
 * Выполняет шифрование/расшифровку в фоне. Состояние переживает смену конфигурации.
 * Если операция не удалась или отменена, недописанный файл результата удаляется.
 */
class CryptoViewModel(application: Application) : AndroidViewModel(application) {
    var state: UiState by mutableStateOf(UiState.Idle)
        private set

    private var job: Job? = null

    fun reset() {
        if (state !is UiState.Working) state = UiState.Idle
    }

    fun cancel() {
        job?.cancel()
    }

    /**
     * @param total размер исходного файла в байтах или -1, если неизвестен (нужен для прогресса).
     * @param password очищается после использования.
     */
    fun start(mode: Mode, source: Uri, target: Uri, total: Long, password: CharArray) {
        if (state is UiState.Working) {
            password.fill('\u0000')
            return
        }
        state = UiState.Working(null)
        val resolver = getApplication<Application>().contentResolver

        job = viewModelScope.launch(Dispatchers.IO) {
            try {
                val onProgress: (Long) -> Unit = { done ->
                    if (total > 0) {
                        state = UiState.Working((done.toDouble() / total).toFloat().coerceIn(0f, 1f))
                    }
                }
                val input = resolver.openInputStream(source)
                    ?: throw IOException("Не удалось открыть исходный файл.")
                input.use {
                    val output = resolver.openOutputStream(target, "wt")
                        ?: throw IOException("Не удалось создать файл результата.")
                    output.use {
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
                state = UiState.Success(
                    if (mode == Mode.Encrypt) "Файл зашифрован и сохранён." else "Файл расшифрован и сохранён.",
                )
            } catch (e: CancellationException) {
                deleteQuietly(resolver, target)
                state = UiState.Idle
            } catch (e: Throwable) {
                deleteQuietly(resolver, target)
                state = UiState.Failure(describe(e))
            } finally {
                password.fill('\u0000')
            }
        }
    }

    private fun deleteQuietly(resolver: ContentResolver, uri: Uri) {
        runCatching { DocumentsContract.deleteDocument(resolver, uri) }
    }

    private fun describe(e: Throwable): String = when (e) {
        is FileCryptoException -> e.message ?: "Ошибка шифрования."
        is OutOfMemoryError -> "Не хватило памяти для расчёта ключа."
        is SecurityException -> "Нет доступа к файлу. Выберите его заново."
        is IOException -> "Ошибка чтения или записи: ${e.message ?: e.javaClass.simpleName}"
        else -> "Непредвиденная ошибка: ${e.message ?: e.javaClass.simpleName}"
    }
}
