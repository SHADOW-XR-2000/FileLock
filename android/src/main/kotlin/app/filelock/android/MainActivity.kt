package app.filelock.android

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.filelock.core.FileNames
import app.filelock.core.Mode
import app.filelock.core.batch.BatchProgress

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            FileLockTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    FileLockApp()
                }
            }
        }
    }
}

@Composable
private fun FileLockTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val context = LocalContext.current
    val colors = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
            if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        dark -> darkColorScheme()
        else -> lightColorScheme()
    }
    MaterialTheme(colorScheme = colors, content = content)
}

private const val PREFS = "filelock"
private const val KEY_TREE = "output_tree"

/** Ранее выбранная папка результата, если разрешение на неё ещё действует. */
private fun savedTree(context: Context): Uri? {
    val text = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_TREE, null) ?: return null
    val uri = runCatching { Uri.parse(text) }.getOrNull() ?: return null
    val granted = context.contentResolver.persistedUriPermissions.any { it.uri == uri && it.isWritePermission }
    return if (granted) uri else null
}

@Composable
private fun FileLockApp(vm: CryptoViewModel = viewModel()) {
    val context = LocalContext.current

    var mode by remember { mutableStateOf(Mode.Encrypt) }
    // Пароль хранится только в памяти (remember, не rememberSaveable): в saved state он не попадает.
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var renameOnConflict by remember { mutableStateOf(true) }
    var tree by remember { mutableStateOf(savedTree(context)) }
    val treeName = remember(tree) { tree?.let { vm.folderName(it) } }

    val state = vm.state
    val sources = vm.sources
    val working = vm.isBusy
    val encrypting = mode == Mode.Encrypt

    // Пока идёт работа, экран не гаснет.
    val view = LocalView.current
    DisposableEffect(working) {
        view.keepScreenOn = working
        onDispose { view.keepScreenOn = false }
    }

    // После завершения пароль из полей убираем.
    LaunchedEffect(state) {
        if (state is UiState.Finished) {
            password = ""
            confirm = ""
        }
    }

    val pickFiles = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris: List<Uri> ->
        vm.addSources(uris)
    }
    val pickFolder = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri: Uri? ->
        if (uri != null) {
            runCatching {
                context.contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                )
            }
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY_TREE, uri.toString()).apply()
            tree = uri
        }
    }

    val passwordsMatch = !encrypting || password == confirm
    val canRun = sources.isNotEmpty() && tree != null && password.isNotEmpty() && passwordsMatch && !working

    fun switchMode(newMode: Mode) {
        mode = newMode
        password = ""
        confirm = ""
        vm.clearSources()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .safeDrawingPadding()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text("FileLock", style = MaterialTheme.typography.headlineMedium)
        Text(
            "Шифрование файлов по паролю: AES-256-GCM, ключ из пароля через Argon2id.",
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
                    Text(
                        if (encrypting) "Файлы не выбраны" else "Выберите файлы .flk",
                        style = MaterialTheme.typography.bodyLarge,
                    )
                } else {
                    val total = sources.sumOf { maxOf(0L, it.size) }
                    Text("Выбрано: ${sources.size} (${FileNames.humanSize(total)})", style = MaterialTheme.typography.titleMedium)
                    for (file in sources.take(5)) {
                        Text(file.name, style = MaterialTheme.typography.bodySmall)
                    }
                    if (sources.size > 5) Text("…и ещё ${sources.size - 5}", style = MaterialTheme.typography.bodySmall)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(enabled = !working, onClick = { pickFiles.launch(arrayOf("*/*")) }) { Text("Добавить файлы…") }
                    TextButton(enabled = !working && sources.isNotEmpty(), onClick = { vm.clearSources() }) { Text("Очистить") }
                }
            }
        }

        // ---- куда сохранять ----
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Папка для результата", style = MaterialTheme.typography.titleSmall)
                Text(treeName ?: "не выбрана", style = MaterialTheme.typography.bodyMedium)
                OutlinedButton(enabled = !working, onClick = { pickFolder.launch(null) }) { Text("Выбрать папку…") }
                Text("Если файл результата уже есть", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 8.dp))
                ChoiceRow(selected = renameOnConflict, enabled = !working, label = "Сохранить под новым именем: имя (1)") { renameOnConflict = true }
                ChoiceRow(selected = !renameOnConflict, enabled = !working, label = "Пропустить файл") { renameOnConflict = false }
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
            onClick = {
                tree?.let { vm.start(mode, it, renameOnConflict, password.toCharArray()) }
            },
            enabled = canRun,
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (encrypting) "Зашифровать" else "Расшифровать") }

        // ---- ход работы и итог ----
        when (state) {
            is UiState.Idle -> Unit
            is UiState.Working -> {
                val progress = state.progress
                if (progress == null) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Text("Подготовка…", style = MaterialTheme.typography.bodySmall)
                } else {
                    ProgressBlock(progress)
                }
                OutlinedButton(onClick = { vm.cancel() }) { Text("Отмена") }
                Text(
                    "Не закрывайте приложение, пока идёт работа.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            is UiState.Finished -> ResultBlock(state.progress)
            is UiState.Failure -> Text(state.message, color = MaterialTheme.colorScheme.error)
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
