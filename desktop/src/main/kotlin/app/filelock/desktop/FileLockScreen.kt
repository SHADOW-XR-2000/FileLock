package app.filelock.desktop

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import app.filelock.core.FileNames
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.awt.Desktop
import java.awt.FileDialog
import java.awt.Frame
import java.io.File

@Composable
fun FileLockScreen(parent: Frame) {
    val session = remember { CryptoSession(CoroutineScope(SupervisorJob() + Dispatchers.IO)) }
    DisposableEffect(session) { onDispose { session.close() } }

    var mode by remember { mutableStateOf(Mode.Encrypt) }
    var source by remember { mutableStateOf<File?>(null) }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }

    val state = session.state
    val working = state is UiState.Working
    val encrypting = mode == Mode.Encrypt

    // После успеха пароль из полей убираем.
    LaunchedEffect(state) {
        if (state is UiState.Success) {
            password = ""
            confirm = ""
        }
    }

    val passwordsMatch = !encrypting || password == confirm
    val canRun = source != null && password.isNotEmpty() && passwordsMatch && !working

    fun onAction() {
        val src = source ?: return
        val suggested = if (encrypting) FileNames.encryptedName(src.name) else FileNames.decryptedName(src.name)
        val target = pickFile(
            parent = parent,
            title = if (encrypting) "Сохранить зашифрованный файл" else "Сохранить расшифрованный файл",
            save = true,
            directory = src.parentFile,
            name = suggested,
        ) ?: return
        if (runCatching { target.canonicalFile == src.canonicalFile }.getOrDefault(false)) {
            session.fail("Нельзя сохранять результат поверх исходного файла.")
            return
        }
        session.start(mode, src, target, password.toCharArray())
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(
            modifier = Modifier.widthIn(max = 520.dp).fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text("FileLock", style = MaterialTheme.typography.headlineMedium)
            Text(
                "Шифрование файлов по паролю: AES-256-GCM, ключ из пароля через Argon2id.",
                style = MaterialTheme.typography.bodyMedium,
            )

            TabRow(selectedTabIndex = mode.ordinal) {
                Tab(
                    selected = encrypting,
                    enabled = !working,
                    onClick = {
                        mode = Mode.Encrypt; source = null; password = ""; confirm = ""; session.reset()
                    },
                    text = { Text("Зашифровать") },
                )
                Tab(
                    selected = !encrypting,
                    enabled = !working,
                    onClick = {
                        mode = Mode.Decrypt; source = null; password = ""; confirm = ""; session.reset()
                    },
                    text = { Text("Расшифровать") },
                )
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    val file = source
                    if (file == null) {
                        Text("Файл не выбран", style = MaterialTheme.typography.bodyLarge)
                    } else {
                        Text(file.name, style = MaterialTheme.typography.titleMedium)
                        Text(
                            FileNames.humanSize(file.length()),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    OutlinedButton(
                        enabled = !working,
                        onClick = {
                            val picked = pickFile(
                                parent = parent,
                                title = if (encrypting) "Выберите файл для шифрования" else "Выберите файл .flk",
                                save = false,
                                directory = source?.parentFile,
                                name = null,
                            )
                            if (picked != null) {
                                source = picked
                                session.reset()
                            }
                        },
                    ) { Text("Выбрать файл…") }
                }
            }

            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Пароль") },
                singleLine = true,
                enabled = !working,
                modifier = Modifier.fillMaxWidth(),
                visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                trailingIcon = {
                    TextButton(onClick = { showPassword = !showPassword }) {
                        Text(if (showPassword) "Скрыть" else "Показать")
                    }
                },
            )

            if (encrypting) {
                OutlinedTextField(
                    value = confirm,
                    onValueChange = { confirm = it },
                    label = { Text("Повторите пароль") },
                    singleLine = true,
                    enabled = !working,
                    isError = confirm.isNotEmpty() && !passwordsMatch,
                    supportingText = {
                        if (confirm.isNotEmpty() && !passwordsMatch) Text("Пароли не совпадают")
                    },
                    modifier = Modifier.fillMaxWidth(),
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                )
                Text(
                    "Пароль нигде не сохраняется и не восстанавливается. Забудете его — файл не открыть. " +
                        "Лучше выбрать пароль от 12 символов.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Button(
                onClick = { onAction() },
                enabled = canRun,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(if (encrypting) "Зашифровать" else "Расшифровать") }

            when (state) {
                is UiState.Idle -> Unit
                is UiState.Working -> {
                    val progress = state.progress
                    if (progress == null) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        Text("Подготовка ключа…", style = MaterialTheme.typography.bodySmall)
                    } else {
                        LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth())
                        Text("${(progress * 100).toInt()}%", style = MaterialTheme.typography.bodySmall)
                    }
                    OutlinedButton(onClick = { session.cancel() }) { Text("Отмена") }
                }
                is UiState.Success -> {
                    Text(state.message, color = MaterialTheme.colorScheme.primary)
                    Text(state.output.absolutePath, style = MaterialTheme.typography.bodySmall)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { openFolder(state.output) }) { Text("Показать папку") }
                    }
                }
                is UiState.Failure -> Text(state.message, color = MaterialTheme.colorScheme.error)
            }
        }
    }
}

/** Системный диалог выбора файла. Блокирует вызывающий поток, пока диалог открыт. */
private fun pickFile(parent: Frame, title: String, save: Boolean, directory: File?, name: String?): File? {
    val dialog = FileDialog(parent, title, if (save) FileDialog.SAVE else FileDialog.LOAD)
    if (directory != null) dialog.directory = directory.absolutePath
    if (name != null) dialog.file = name
    dialog.isVisible = true
    val chosen = dialog.file ?: return null
    return File(dialog.directory, chosen)
}

private fun openFolder(file: File) {
    runCatching {
        val folder = file.absoluteFile.parentFile ?: return
        if (Desktop.isDesktopSupported()) Desktop.getDesktop().open(folder)
    }
}
