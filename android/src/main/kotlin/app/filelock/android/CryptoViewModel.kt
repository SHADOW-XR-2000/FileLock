package app.filelock.android

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import app.filelock.core.FileCryptoSession
import app.filelock.core.FileNames
import app.filelock.core.Mode
import app.filelock.core.batch.BatchJob
import app.filelock.core.batch.BatchOptions
import app.filelock.core.batch.BatchProcessor
import app.filelock.core.batch.BatchProgress
import app.filelock.core.batch.JobIo
import app.filelock.core.batch.NameAllocator
import app.filelock.core.batch.SkipFileException
import app.filelock.core.describeError
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

class SourceFile(val uri: Uri, val name: String, val size: Long)

sealed interface UiState {
    data object Idle : UiState

    data class Working(val progress: BatchProgress?) : UiState

    data class Finished(val progress: BatchProgress) : UiState

    data class Failure(val message: String) : UiState
}

/**
 * Выполняет пачку в фоне; состояние и список файлов переживают смену конфигурации.
 * Результаты пишутся в папку, выбранную через системный выбор: для каждого файла создаётся документ,
 * при ошибке или отмене недописанный документ удаляется.
 */
class CryptoViewModel(application: Application) : AndroidViewModel(application) {
    var state: UiState by mutableStateOf(UiState.Idle)
        private set

    var sources: List<SourceFile> by mutableStateOf(emptyList())
        private set

    @Volatile
    private var cancelRequested = false

    val isBusy: Boolean get() = state is UiState.Working

    private val resolver: ContentResolver get() = getApplication<Application>().contentResolver

    fun reset() {
        if (!isBusy) state = UiState.Idle
    }

    fun cancel() {
        cancelRequested = true
    }

    fun clearSources() {
        if (isBusy) return
        sources = emptyList()
        state = UiState.Idle
    }

    fun addSources(uris: List<Uri>) {
        if (isBusy || uris.isEmpty()) return
        state = UiState.Idle
        viewModelScope.launch(Dispatchers.IO) {
            val known = sources.map { it.uri }.toHashSet()
            val added = uris.filter { known.add(it) }.map { describe(it) }
            sources = sources + added
        }
    }

    private fun describe(uri: Uri): SourceFile {
        var name = uri.lastPathSegment ?: "file"
        var size = -1L
        runCatching {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val nameIndex = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (nameIndex >= 0 && !c.isNull(nameIndex)) name = c.getString(nameIndex)
                    val sizeIndex = c.getColumnIndex(OpenableColumns.SIZE)
                    if (sizeIndex >= 0 && !c.isNull(sizeIndex)) size = c.getLong(sizeIndex)
                }
            }
        }
        return SourceFile(uri, name, size)
    }

    /** Название выбранной папки для показа пользователю. */
    fun folderName(tree: Uri): String {
        var name: String? = null
        runCatching {
            val doc = DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
            resolver.query(doc, arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) name = c.getString(0)
            }
        }
        return name ?: tree.lastPathSegment ?: "выбрана"
    }

    /**
     * @param renameOnConflict true: занятое имя получает номер «имя (1)»; false: такой файл пропускается.
     * @param password очищается после использования.
     */
    fun start(mode: Mode, tree: Uri, renameOnConflict: Boolean, password: CharArray) {
        if (isBusy || sources.isEmpty()) {
            password.fill('\u0000')
            return
        }
        cancelRequested = false
        state = UiState.Working(null)
        val batch = sources

        viewModelScope.launch(Dispatchers.IO) {
            try {
                val treeId = DocumentsContract.getTreeDocumentId(tree)
                val parent = DocumentsContract.buildDocumentUriUsingTree(tree, treeId)
                val allocator = NameAllocator(listChildNames(tree, treeId), renameOnConflict)

                val jobs = batch.map { src ->
                    BatchJob(src.name, src.size) { openJob(mode, src, parent, allocator) }
                }
                val cores = Runtime.getRuntime().availableProcessors()
                val options = BatchOptions(cryptoThreads = cores.coerceIn(1, 4), smallFileWorkers = 2)

                FileCryptoSession(password).use { session ->
                    val result = BatchProcessor.run(
                        mode = mode,
                        jobs = jobs,
                        session = session,
                        options = options,
                        describe = ::describeError,
                        isCancelled = { cancelRequested || !isActive },
                        onProgress = { state = UiState.Working(it) },
                    )
                    state = UiState.Finished(result)
                }
            } catch (t: Throwable) {
                state = UiState.Failure(describeError(t))
            } finally {
                password.fill('\u0000')
            }
        }
    }

    private fun listChildNames(tree: Uri, treeId: String): List<String> {
        val names = ArrayList<String>()
        val children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, treeId)
        resolver.query(children, arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME), null, null, null)?.use { c ->
            while (c.moveToNext()) c.getString(0)?.let { names += it }
        }
        return names
    }

    private fun openJob(mode: Mode, src: SourceFile, parent: Uri, allocator: NameAllocator): JobIo {
        val desired = if (mode == Mode.Encrypt) FileNames.encryptedName(src.name) else FileNames.decryptedName(src.name)
        val name = allocator.claim(desired) ?: throw SkipFileException("файл уже существует: $desired")
        val mime = if (mode == Mode.Encrypt) "application/octet-stream" else guessMime(name)

        val input = resolver.openInputStream(src.uri) ?: throw IOException("Не удалось открыть исходный файл.")
        var document: Uri? = null
        var output: OutputStream? = null
        try {
            document = DocumentsContract.createDocument(resolver, parent, mime, name)
                ?: throw IOException("Не удалось создать файл результата.")
            output = resolver.openOutputStream(document, "wt")
                ?: throw IOException("Не удалось открыть файл результата для записи.")
            return DocumentJobIo(resolver, input, output, document)
        } catch (t: Throwable) {
            runCatching { input.close() }
            runCatching { output?.close() }
            document?.let { runCatching { DocumentsContract.deleteDocument(resolver, it) } }
            throw t
        }
    }

    private fun guessMime(fileName: String): String {
        val ext = fileName.substringAfterLast('.', "").lowercase()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
    }

    private class DocumentJobIo(
        private val resolver: ContentResolver,
        override val input: InputStream,
        override val output: OutputStream,
        private val document: Uri,
    ) : JobIo {
        override fun commit() {
            output.close()
            input.close()
        }

        override fun abort() {
            runCatching { output.close() }
            runCatching { input.close() }
            runCatching { DocumentsContract.deleteDocument(resolver, document) }
        }
    }
}
