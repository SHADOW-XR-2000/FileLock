package app.filelock.core

import java.util.Locale

/** Подбор имени результата по имени исходного файла и человекочитаемый размер. */
object FileNames {
    /** 1536 -> "1.5 КБ"; отрицательное значение (размер неизвестен) -> "—". */
    fun humanSize(bytes: Long): String {
        if (bytes < 0) return "—"
        if (bytes < 1024) return "$bytes Б"
        val units = arrayOf("КБ", "МБ", "ГБ", "ТБ")
        var value = bytes / 1024.0
        var i = 0
        while (value >= 1024 && i < units.lastIndex) {
            value /= 1024
            i++
        }
        return String.format(Locale.ROOT, "%.1f %s", value, units[i])
    }

    private val suffix = ".${FileCrypto.EXTENSION}"

    /** photo.jpg -> photo.jpg.flk */
    fun encryptedName(original: String): String = original + suffix

    /** photo.jpg.flk -> photo.jpg; всё остальное -> имя.dec, чтобы не затереть чужой файл. */
    fun decryptedName(encrypted: String): String =
        if (encrypted.length > suffix.length && encrypted.endsWith(suffix, ignoreCase = true)) {
            encrypted.dropLast(suffix.length)
        } else {
            "$encrypted.dec"
        }
}
