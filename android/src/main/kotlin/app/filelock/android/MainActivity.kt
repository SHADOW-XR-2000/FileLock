package app.filelock.android

import android.app.Activity
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import app.filelock.core.FileNames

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

private class PickedFile(val uri: Uri, val name: String, val size: Long)

private class SaveRequest(val name: String, val mime: String)

/** ACTION_CREATE_DOCUMENT с подсказкой имени и типа файла. */
private class CreateDocumentWithType : ActivityResultContract<SaveRequest, Uri?>() {
    override fun createIntent(context: Context, input: SaveRequest): Intent =
        Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType(input.mime)
            .putExtra(Intent.EXTRA_TITLE, input.name)

    override fun parseResult(resultCode: Int, intent: Intent?): Uri? =
        if (resultCode == Activity.RESULT_OK) intent?.data else null
}

private fun queryFile(resolver: ContentResolver, uri: Uri): PickedFile {
    var name = uri.lastPathSegment ?: "file"
    var size = -1L
    resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
        if (c.moveToFirst()) {
            val nameIndex = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (nameIndex >= 0 && !c.isNull(nameIndex)) name = c.getString(nameIndex)
            val sizeIndex = c.getColumnIndex(OpenableColumns.SIZE)
            if (sizeIndex >= 0 && !c.isNull(sizeIndex)) size = c.getLong(sizeIndex)
        }
    }
    return PickedFile(uri, name, size)
}

private fun guessMime(fileName: String): String {
    val ext = fileName.substringAfterLast('.', "").lowercase()
    return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
}

@Composable
private fun FileLockApp(vm: CryptoViewModel = viewModel()) {
    val context = LocalContext.current

    var mode by remember { mutableStateOf(Mode.Encrypt) }
    var picked by remember { mutableStateOf<PickedFile?>(null) }
    // Пароль хранится только в памяти (remember, не rememberSaveable): в saved state он не попадает.
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }

    val state = vm.state
    val working = state is UiState.Working
    val encrypting = mode == Mode.Encrypt

    // Пока идёт работа, экран не гаснет.
    val view = LocalView.current
    DisposableEffect(working) {
        view.keepScreenOn = working
        onDispose { view.keepScreenOn = false }
    }

    // После успеха пароль из полей убираем.
    LaunchedEffect(state) {
        if (state is UiState.Success) {
            password = ""
            confirm = ""
        }
    }

    val openLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) {
            picked = queryFile(context.contentResolver, uri)
            vm.reset()
        }
    }
    val saveLauncher = rememberLauncherForActivityResult(CreateDocumentWithType()) { uri: Uri? ->
        val src = picked
        if (uri != null && src != null) {
            vm.start(mode, src.uri, uri, src.size, password.toCharArray())
        }
    }

    val passwordsMatch = !encrypting || password == confirm
    val canRun = picked != null && password.isNotEmpty() && passwordsMatch && !working

    fun switchMode(newMode: Mode) {
        mode = newMode
        picked = null
        password = ""
        confirm = ""
        vm.reset()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .safeDrawingPadding()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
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
                onClick = { switchMode(Mode.Encrypt) },
                text = { Text("Зашифровать") },
            )
            Tab(
                selected = !encrypting,
                enabled = !working,
                onClick = { switchMode(Mode.Decrypt) },
                text = { Text("Расшифровать") },
            )
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val file = picked
                if (file == null) {
                    Text(
                        if (encrypting) "Файл не выбран" else "Выберите файл .flk",
                        style = MaterialTheme.typography.bodyLarge,
                    )
                } else {
                    Text(file.name, style = MaterialTheme.typography.titleMedium)
                    Text(FileNames.humanSize(file.size), style = MaterialTheme.typography.bodySmall)
                }
                OutlinedButton(
                    enabled = !working,
                    onClick = { openLauncher.launch(arrayOf("*/*")) },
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
            onClick = {
                picked?.let { src ->
                    val request = if (encrypting) {
                        SaveRequest(FileNames.encryptedName(src.name), "application/octet-stream")
                    } else {
                        val name = FileNames.decryptedName(src.name)
                        SaveRequest(name, guessMime(name))
                    }
                    saveLauncher.launch(request)
                }
            },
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
                OutlinedButton(onClick = { vm.cancel() }) { Text("Отмена") }
            }
            is UiState.Success -> Text(state.message, color = MaterialTheme.colorScheme.primary)
            is UiState.Failure -> Text(state.message, color = MaterialTheme.colorScheme.error)
        }
    }
}
