package app.filelock.desktop

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import app.filelock.core.FileCrypto
import java.awt.Component
import java.awt.datatransfer.DataFlavor
import java.awt.dnd.DnDConstants
import java.awt.dnd.DropTarget
import java.awt.dnd.DropTargetAdapter
import java.awt.dnd.DropTargetDropEvent
import java.io.File
import javax.swing.UIManager

fun main() {
    // Окно выбора папки (Swing) в стиле системы, а не стандартное «металлическое».
    runCatching { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName()) }

    // Пока человек выбирает файлы и вводит пароль, JVM разгоняет шифрование (иначе первые секунды медленные).
    Thread({ runCatching { FileCrypto.warmUp() } }, "filelock-warmup").apply {
        isDaemon = true
        priority = Thread.MIN_PRIORITY
        start()
    }

    application {
        val windowState = rememberWindowState(size = DpSize(640.dp, 860.dp))
        Window(
            onCloseRequest = ::exitApplication,
            title = "FileLock",
            state = windowState,
        ) {
            var sources by remember { mutableStateOf(listOf<File>()) }

            // Перетаскивание файлов и папок из проводника в окно.
            DisposableEffect(window) {
                val add: (List<File>) -> Unit = { dropped ->
                    sources = (sources + dropped).distinctBy { it.absoluteFile.normalize().path }
                }
                installDropTarget(window, add)
                installDropTarget(window.contentPane, add)
                onDispose {}
            }

            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    FileLockScreen(
                        parent = window,
                        sources = sources,
                        onSourcesChange = { sources = it },
                    )
                }
            }
        }
    }
}

private fun installDropTarget(component: Component, onFiles: (List<File>) -> Unit) {
    component.dropTarget = DropTarget(
        component,
        DnDConstants.ACTION_COPY,
        object : DropTargetAdapter() {
            override fun drop(event: DropTargetDropEvent) {
                try {
                    event.acceptDrop(DnDConstants.ACTION_COPY)
                    val data = event.transferable.getTransferData(DataFlavor.javaFileListFlavor) as List<*>
                    onFiles(data.filterIsInstance<File>())
                    event.dropComplete(true)
                } catch (t: Throwable) {
                    event.dropComplete(false)
                }
            }
        },
        true,
    )
}
