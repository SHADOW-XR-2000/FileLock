package app.filelock.core

import java.io.IOException

/**
 * Сообщение об ошибке для пользователя. Намеренно не ссылается на java.nio.file:
 * этих классов нет на Android 7.x (API 24–25), а проверка `is` загрузила бы их.
 * Десктопный код может добавить свои уточнения поверх этой функции.
 */
fun describeError(e: Throwable): String = when (e) {
    is FileCryptoException -> e.message ?: "Ошибка шифрования."
    is OutOfMemoryError -> "Не хватило памяти. Закройте другие программы и повторите."
    is SecurityException -> "Нет доступа к файлу. Выберите его заново."
    is IOException -> "Ошибка чтения или записи: ${e.message ?: e.javaClass.simpleName}"
    else -> "Непредвиденная ошибка: ${e.message ?: e.javaClass.simpleName}"
}
