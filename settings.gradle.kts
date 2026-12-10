pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "FileLock"

include(":core")    // шифрование: чистый Kotlin/JVM, общий для всех платформ
include(":desktop") // Windows (и позже Linux/macOS): Compose Desktop
include(":android") // Android: Jetpack Compose
