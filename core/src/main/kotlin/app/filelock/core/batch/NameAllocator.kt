package app.filelock.core.batch

import java.util.Locale

/**
 * Подбирает имена результатов в одной папке, где нельзя проверить наличие файла по пути
 * (например, папка Android, выбранная через системный выбор). Потокобезопасен.
 * Имена сравниваются без учёта регистра: так безопаснее для большинства файловых систем телефона.
 *
 * @param existing имена, которые в папке уже есть.
 * @param renameOnConflict true: занятое имя заменяется на «имя (1).расширение»; false: файл пропускается (null).
 */
class NameAllocator(existing: Collection<String>, private val renameOnConflict: Boolean) {
    private val taken = HashSet<String>().apply { existing.forEach { add(key(it)) } }

    @Synchronized
    fun claim(desired: String): String? {
        if (taken.add(key(desired))) return desired
        if (!renameOnConflict) return null
        val dot = desired.lastIndexOf('.')
        for (n in 1..100_000) {
            val candidate = if (dot > 0) {
                desired.substring(0, dot) + " ($n)" + desired.substring(dot)
            } else {
                "$desired ($n)"
            }
            if (taken.add(key(candidate))) return candidate
        }
        return null
    }

    private fun key(name: String) = name.lowercase(Locale.ROOT)
}
