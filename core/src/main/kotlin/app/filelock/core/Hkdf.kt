package app.filelock.core

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** HKDF на HMAC-SHA256 по RFC 5869: из общего мастер-ключа получает независимый ключ каждого файла. */
internal object Hkdf {
    private const val ALGORITHM = "HmacSHA256"
    private const val HASH_LEN = 32

    fun derive(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray =
        expand(extract(salt, ikm), info, length)

    fun extract(salt: ByteArray, ikm: ByteArray): ByteArray {
        // RFC 5869: пустая соль заменяется строкой нулей длиной в хеш.
        val key = if (salt.isEmpty()) ByteArray(HASH_LEN) else salt
        val mac = Mac.getInstance(ALGORITHM)
        mac.init(SecretKeySpec(key, ALGORITHM))
        return mac.doFinal(ikm)
    }

    fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..(255 * HASH_LEN)) { "Недопустимая длина ключа" }
        val mac = Mac.getInstance(ALGORITHM)
        mac.init(SecretKeySpec(prk, ALGORITHM))
        val out = ByteArray(length)
        var previous = ByteArray(0)
        var position = 0
        var counter = 1
        while (position < length) {
            mac.update(previous)
            mac.update(info)
            mac.update(counter.toByte())
            previous = mac.doFinal()
            val n = minOf(HASH_LEN, length - position)
            System.arraycopy(previous, 0, out, position, n)
            position += n
            counter++
        }
        return out
    }
}
