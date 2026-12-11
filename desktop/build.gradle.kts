import org.jetbrains.compose.desktop.application.dsl.TargetFormat
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm")
    kotlin("plugin.compose")
    id("org.jetbrains.compose")
}

dependencies {
    implementation(project(":core"))
    implementation(compose.desktop.currentOs)
    implementation(compose.material3)
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.1")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

compose.desktop {
    application {
        mainClass = "app.filelock.desktop.MainKt"

        nativeDistributions {
            // Msi требует WiX на Windows. Портативная папка (createDistributable) не требует ничего.
            targetFormats(TargetFormat.Msi)
            packageName = "FileLock"
            packageVersion = "1.1.0"
            // Только ASCII: jpackage на Windows записывает эти поля в ресурсы .exe
            // и спотыкается о не-латинские символы (сборка падала с кодом 1).
            description = "File encryption and decryption with a password"
            vendor = "FileLock"
            copyright = "FileLock"
            // Плагин не определяет нужные модули JDK сам; полный набор надёжнее, хоть и крупнее.
            includeAllModules = true

            windows {
                menuGroup = "FileLock"
                shortcut = true
                upgradeUuid = "b7c4d2e8-5f1a-4c3b-9d6e-2a8f0c1e7b43"
            }
        }
    }
}
