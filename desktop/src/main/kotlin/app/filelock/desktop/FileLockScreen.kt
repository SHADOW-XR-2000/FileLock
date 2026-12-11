package app.filelock.desktop

import androidx.compose.foundation.clickable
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
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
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
import app.filelock.core.Mode
import app.filelock.core.batch.BatchProgress
import app.filelock.core.batch.ConflictPolicy
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.awt.Desktop
import java.awt.FileDialog
import java.awt.Frame
import java.io.File
import javax.swing.JFileChooser

@Composable
fun FileLockScreen(
    parent: Frame,
    sources: List<File>,
    onSourcesChange: (List<File>) -> Unit,
) {
    val session = remember { BatchSession(CoroutineScope(SupervisorJob() + Dispatchers.IO)) }
    DisposableEffect(session) { onDispose { session.close() } }

    var mode by remember { mutableStateOf(Mode.Encrypt) }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var useOutputDir by remember { mutableStateOf(false) }
    var outputDir by remember { mutableStateOf<File?>(null) }
    var policy by remember { mutableStateOf(ConflictPolicy.Skip) }

    val state = session.state
    val working = session.isBusy
    val encrypting = mode == Mode.Encrypt

    // После завершения пароль из полей убираем.
    LaunchedEffect(state) {
        if (state is UiState.Finished) {
            password = ""
            confirm = ""
        }
    }

    val passwordsMatch = !encrypting || password == confirm
    val outputOk = !useOutputDir || outputDir != null
    val canRun = sources.isNotEmpty() && password.isNotEmpty() && passwordsMatch && outputOk && !working

    fun switchMode(newMode: Mode) {
        mode = newMode
        password = ""
        confirm = ""
        session.reset()
    }

    fun onAction() {
        session.start(
            mode = mode,
            sources = sources.map { it.toPath() },
            outputDir = if (useOutputDir) outputDir?.toPath() else null,
            policy = policy,
            password = password.toCharArray(),
        )
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(
            modifier = Modifier.widthIn(max = 560.dp).fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text("FileLock", style = MaterialTheme.typography.headlineMedium)
            Text(
                "Шифрование файлов и папок по паролю: AES-256-GCM, ключ из пароля через Argon2id.",
                style = MaterialTheme.typography.bodyMedium,
            )

            TabRow(selectedTabIndex = mode.ordinal) {
                Tab(selected = encrypting, enabled = !working, onClick = { switchMode(Mode.Encrypt) }, text = { Text("Зашифровать") })
                Tab(selected = !encrypting, enabled = !working, onClick = { switchMode(Mode.Decrypt) }, text = { Text("Расшифровать") })
            }

            // ---- что обрабатывать ----
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (sources.isEmpty()) {
                        Text("Перетащите сюда файлы или папки либо добавьте их кнопками ниже.", style = MaterialTheme.typography.bodyLarge)
                    } else {
                        Text("Выбрано: ${sources.size}", style = MaterialTheme.typography.titleMedium)
                        for (file in sources.take(6)) {
                            Text(
                                (if (file.isDirectory) "Папка: " else "") + file.name.ifEmpty { file.path },
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        if (sources.size > 6) {
                            Text("…и ещё ${sources.size - 6}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            enabled = !working,
                            onClick = {
                                val picked = pickFiles(parent, if (encrypting) "Выберите файлы для шифрования" else "Выберите файлы .flk", sources.lastOrNull()?.parentFile)
                                if (picked.isNotEmpty()) {
                                    onSourcesChange(merge(sources, picked))
                                    session.reset()
                                }
                            },
                        ) { Text("Добавить файлы…") }
                        OutlinedButton(
                            enabled = !working,
                            onClick = {
                                val picked = pickFolder(parent, "Выберите папку", sources.lastOrNull()?.parentFile)
                                if (picked != null) {
                                    onSourcesChange(merge(sources, listOf(picked)))
                                    session.reset()
                                }
                            },
                        ) { Text("Добавить папку…") }
                        TextButton(
                            enabled = !working && sources.isNotEmpty(),
                            onClick = { onSourcesChange(emptyList()); session.reset() },
                        ) { Text("Очистить") }
                    }
                }
            }

            // ---- куда сохранять ----
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Куда сохранять", style = MaterialTheme.typography.titleSmall)
                    ChoiceRow(selected = !useOutputDir, enabled = !working, label = "Рядом с исходными файлами") { useOutputDir = false }
                    ChoiceRow(selected = useOutputDir, enabled = !working, label = "В отдельную папку (структура папок сохраняется)") { useOutputDir = true }
                    if (useOutputDir) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                enabled = !working,
                                onClick = { pickFolder(parent, "Папка для результата", outputDir)?.let { outputDir = it } },
                            ) { Text("Выбрать папку…") }
                            Text(outputDir?.path ?: "не выбрана", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    Text("Если файл результата уже есть", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 8.dp))
                    ChoiceRow(selected = policy == ConflictPolicy.Skip, enabled = !working, label = "Пропустить файл") { policy = ConflictPolicy.Skip }
                    ChoiceRow(selected = policy == ConflictPolicy.Rename, enabled = !working, label = "Сохранить под новым именем: имя (1)") { policy = ConflictPolicy.Rename }
                    ChoiceRow(selected = policy == ConflictPolicy.Overwrite, enabled = !working, label = "Заменить") { policy = ConflictPolicy.Overwrite }
                }
            }

            // ---- пароль ----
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
                    TextButton(onClick = { showPassword = !showPassword }) { Text(if (showPassword) "Скрыть" else "Показать") }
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
                    supportingText = { if (confirm.isNotEmpty() && !passwordsMatch) Text("Пароли не совпадают") },
                    modifier = Modifier.fillMaxWidth(),
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                )
                Text(
                    "Пароль нигде не сохраняется и не восстанавливается. Забудете его — файлы не открыть. " +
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

            // ---- ход работы и итог ----
            when (state) {
                is UiState.Idle -> Unit
                is UiState.Planning -> {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Text("Ищу файлы…", style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(onClick = { session.cancel() }) { Text("Отмена") }
                }
                is UiState.Working -> {
                    ProgressBlock(state.progress)
                    OutlinedButton(onClick = { session.cancel() }) { Text("Отмена") }
                }
                is UiState.Finished -> {
                    ResultBlock(state.progress)
                    OutlinedButton(onClick = { openFolder(outputDir?.takeIf { useOutputDir } ?: sources.firstOrNull()?.let { if (it.isDirectory) it else it.parentFile }) }) {
                        Text("Показать папку")
                    }
                }
                is UiState.Failure -> Text(state.message, color = MaterialTheme.colorScheme.error)
            }
        }
    }
}

@Composable
private fun ChoiceRow(selected: Boolean, enabled: Boolean, label: String, onSelect: () -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth().clickable(enabled = enabled, onClick = onSelect),
    ) {
        RadioButton(selected = selected, onClick = onSelect, enabled = enabled)
        Text(label, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun ProgressBlock(p: BatchProgress) {
    LinearProgressIndicator(progress = { p.fraction }, modifier = Modifier.fillMaxWidth())
    Text(
        "${(p.fraction * 100).toInt()}%  •  файлов ${p.handledFiles} из ${p.totalFiles}",
        style = MaterialTheme.typography.bodyMedium,
    )
    val speed = p.bytesPerSecond
    if (speed > 0) {
        val eta = p.etaSeconds?.let { "  •  осталось ${formatDuration(it)}" } ?: ""
        Text(
            "${FileNames.humanSize(speed.toLong())}/с  •  ${FileNames.humanSize(p.processedBytes)} из ${FileNames.humanSize(p.totalBytes)}$eta",
            style = MaterialTheme.typography.bodySmall,
        )
    } else {
        Text("Подготовка ключа…", style = MaterialTheme.typography.bodySmall)
    }
    for (name in p.activeFiles.take(2)) {
        Text(name, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun ResultBlock(p: BatchProgress) {
    val title = if (p.cancelled) "Отменено." else "Готово."
    Text(
        "$title Обработано: ${p.doneFiles}" +
            (if (p.skippedFiles > 0) ", пропущено: ${p.skippedFiles}" else "") +
            (if (p.failedFiles > 0) ", с ошибками: ${p.failedFiles}" else ""),
        color = if (p.failedFiles > 0) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
        style = MaterialTheme.typography.titleMedium,
    )
    for (issue in p.failures.take(8)) {
        Text("${issue.label}: ${issue.message}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
    }
    if (p.failedFiles > 8) Text("…и ещё ${p.failedFiles - 8} с ошибками", style = MaterialTheme.typography.bodySmall)
    for (issue in p.skips.take(4)) {
        Text("${issue.label}: пропущен, ${issue.message}", style = MaterialTheme.typography.bodySmall)
    }
    if (p.skippedFiles > 4) Text("…и ещё ${p.skippedFiles - 4} пропущено", style = MaterialTheme.typography.bodySmall)
}

private fun formatDuration(seconds: Long): String {
    val h = seconds / 3600
    val m = (seconds % 3600) / 60
    val s = seconds % 60
    return if (h > 0) "%d:%02d:%02d".format(h, m, s) else "%d:%02d".format(m, s)
}

private fun merge(current: List<File>, added: List<File>): List<File> =
    (current + added).distinctBy { it.absoluteFile.normalize().path }

/** Системный диалог выбора нескольких файлов. Блокирует поток, пока диалог открыт. */
private fun pickFiles(parent: Frame, title: String, directory: File?): List<File> {
    val dialog = FileDialog(parent, title, FileDialog.LOAD)
    dialog.isMultipleMode = true
    if (directory != null) dialog.directory = directory.absolutePath
    dialog.isVisible = true
    return dialog.files?.toList() ?: emptyList()
}

private fun pickFolder(parent: Frame, title: String, start: File?): File? {
    val chooser = JFileChooser(start)
    chooser.dialogTitle = title
    chooser.fileSelectionMode = JFileChooser.DIRECTORIES_ONLY
    return if (chooser.showOpenDialog(parent) == JFileChooser.APPROVE_OPTION) chooser.selectedFile else null
}

private fun openFolder(folder: File?) {
    runCatching {
        if (folder != null && Desktop.isDesktopSupported()) Desktop.getDesktop().open(folder)
    }
}
