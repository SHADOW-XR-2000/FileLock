// Версии плагинов задаются один раз здесь, модули подключают их без версии.
plugins {
    kotlin("jvm") version "2.1.20" apply false
    kotlin("android") version "2.1.20" apply false
    kotlin("plugin.compose") version "2.1.20" apply false
    id("org.jetbrains.compose") version "1.8.0" apply false
    id("com.android.application") version "8.7.3" apply false
}
