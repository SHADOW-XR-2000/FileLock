package app.filelock.core

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.concurrent.CancellationException
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Базовый класс ошибок, текст которых можно показывать пользователю как есть. */
open class FileCryptoException(message: String) : IOException(message)

class NotEncryptedFileException :
    FileCryptoException("Это не файл FileLock или он слишком короткий.")

class UnsupportedVersionException :
    FileCryptoException("Файл создан более новой версией программы. Обновите FileLock.")

/** Ошибка проверки первого блока: чаще всего пароль неверный, но это может быть и повреждение. */
class WrongPasswordOrCorruptedException :
    FileCryptoException("Неверный пароль или файл повреждён.")

class CorruptedFileException(message: String = "Файл повреждён, обрезан или был изменён.") :
    FileCryptoException(message)

/**
 * Формат файла (все числа big-endian):
 *
 *   offset size  поле
 *   0      4     магическая строка "FLCK"
 *   4      1     версия формата (1)
 *   5      1     KDF (1 = Argon2id)
 *   6      4     память Argon2, КиБ
 *   10     4     число проходов Argon2
 *   14     1     параллелизм Argon2
 *   15     16    соль
 *   31     8     префикс nonce (случайный, на файл)
 *   39     4     размер блока открытого текста, байт
 *   43     ...   блоки: AES-256-GCM(ciphertext) || tag(16)
 *
 * Nonce блока = префикс(8) || номер блока(4).
 * AAD каждого блока = весь заголовок(43) || флаг «последний блок»(1).
 * Заголовок в AAD защищает параметры, номер блока в nonce — от перестановки блоков,
 * флаг последнего блока — от обрезания файла.
 */
internal class Header(
    val kdf: KdfParams,
    val salt: ByteArray,
    val noncePrefix: ByteArray,
    val chunkSize: Int,
) {
    fun toBytes(): ByteArray {
        val buf = ByteBuffer.allocate(SIZE) // big-endian по умолчанию
        buf.put(MAGIC)
        buf.put(VERSION)
        buf.put(KDF_ARGON2ID)
        buf.putInt(kdf.memoryKiB)
        buf.putInt(kdf.iterations)
        buf.put(kdf.parallelism.toByte())
        buf.put(salt)
        buf.put(noncePrefix)
        buf.putInt(chunkSize)
        return buf.array()
    }

    companion object {
        val MAGIC = byteArrayOf('F'.code.toByte(), 'L'.code.toByte(), 'C'.code.toByte(), 'K'.code.toByte())
        const val VERSION: Byte = 1
        const val KDF_ARGON2ID: Byte = 1
        const val SALT_SIZE = 16
        const val NONCE_PREFIX_SIZE = 8
        const val SIZE = 4 + 1 + 1 + 4 + 4 + 1 + SALT_SIZE + NONCE_PREFIX_SIZE + 4 // 43

        fun parse(bytes: ByteArray): Header {
            val buf = ByteBuffer.wrap(bytes)
            val magic = ByteArray(4).also { buf.get(it) }
            if (!magic.contentEquals(MAGIC)) throw NotEncryptedFileException()
            val version = buf.get()
            if (version > VERSION || version < 1) throw UnsupportedVersionException()
            if (buf.get() != KDF_ARGON2ID) throw UnsupportedVersionException()
            val memory = buf.getInt()
            val iterations = buf.getInt()
            val parallelism = buf.get().toInt() and 0xFF
            val salt = ByteArray(SALT_SIZE).also { buf.get(it) }
            val prefix = ByteArray(NONCE_PREFIX_SIZE).also { buf.get(it) }
            val chunkSize = buf.getInt()

            val kdf = KdfParams(memory, iterations, parallelism)
            if (!kdf.isValid()) throw CorruptedFileException("Заголовок файла повреждён (параметры ключа).")
            if (chunkSize !in FileCrypto.MIN_CHUNK_SIZE..FileCrypto.MAX_CHUNK_SIZE) {
                throw CorruptedFileException("Заголовок файла повреждён (размер блока).")
            }
            return Header(kdf, salt, prefix, chunkSize)
        }
    }
}

/**
 * Потоковое шифрование/расшифровка: AES-256-GCM блоками, ключ из пароля через Argon2id.
 * Работает с обычными InputStream/OutputStream, поэтому одинаково подходит
 * для java.io.File (Windows/Linux) и Uri через ContentResolver (Android).
 * Память: два буфера по размеру блока, независимо от размера файла.
 */
object FileCrypto {
    const val EXTENSION = "flk"

    const val DEFAULT_CHUNK_SIZE = 1 shl 20 // 1 МиБ
    const val MIN_CHUNK_SIZE = 4 * 1024
    const val MAX_CHUNK_SIZE = 16 * 1024 * 1024

    private const val TAG_SIZE = 16
    private const val TRANSFORMATION = "AES/GCM/NoPadding"

    /**
     * @param isCancelled опрашивается между блоками; если вернул true — бросается CancellationException.
     * @param onProgress получает число уже прочитанных байт источника.
     */
    fun encrypt(
        input: InputStream,
        output: OutputStream,
        password: CharArray,
        kdfParams: KdfParams = KdfParams.DEFAULT,
        chunkSize: Int = DEFAULT_CHUNK_SIZE,
        deriver: KeyDeriver = Argon2idDeriver,
        random: SecureRandom = SecureRandom(),
        isCancelled: () -> Boolean = { false },
        onProgress: (Long) -> Unit = {},
    ) {
        require(kdfParams.isValid()) { "Недопустимые параметры KDF" }
        require(chunkSize in MIN_CHUNK_SIZE..MAX_CHUNK_SIZE) { "Недопустимый размер блока" }

        val salt = ByteArray(Header.SALT_SIZE).also(random::nextBytes)
        val noncePrefix = ByteArray(Header.NONCE_PREFIX_SIZE).also(random::nextBytes)
        val headerBytes = Header(kdfParams, salt, noncePrefix, chunkSize).toBytes()

        val key = deriver.derive(password, salt, kdfParams)
        try {
            val keySpec = SecretKeySpec(key, "AES")
            val cipher = Cipher.getInstance(TRANSFORMATION)
            output.write(headerBytes)

            var current = ByteArray(chunkSize)
            var next = ByteArray(chunkSize)
            var currentLen = readFully(input, current)
            var consumed = currentLen.toLong()
            var index = 0L

            while (true) {
                if (isCancelled()) throw CancellationException("Отменено")
                // Заглядываем на блок вперёд, чтобы знать, последний ли текущий.
                val nextLen = if (currentLen == chunkSize) readFully(input, next) else 0
                val last = nextLen == 0

                cipher.init(
                    Cipher.ENCRYPT_MODE,
                    keySpec,
                    GCMParameterSpec(TAG_SIZE * 8, nonce(noncePrefix, index)),
                )
                cipher.updateAAD(headerBytes)
                cipher.updateAAD(byteArrayOf(if (last) 1 else 0))
                output.write(cipher.doFinal(current, 0, currentLen))
                onProgress(consumed)

                if (last) break
                val tmp = current; current = next; next = tmp
                currentLen = nextLen
                consumed += nextLen
                index++
            }
            output.flush()
            current.fill(0)
            next.fill(0)
        } finally {
            key.fill(0)
        }
    }

    /**
     * @param onProgress получает число уже прочитанных байт зашифрованного файла.
     */
    fun decrypt(
        input: InputStream,
        output: OutputStream,
        password: CharArray,
        deriver: KeyDeriver = Argon2idDeriver,
        isCancelled: () -> Boolean = { false },
        onProgress: (Long) -> Unit = {},
    ) {
        val headerBytes = ByteArray(Header.SIZE)
        if (readFully(input, headerBytes) < Header.SIZE) throw NotEncryptedFileException()
        val header = Header.parse(headerBytes)

        val key = deriver.derive(password, header.salt, header.kdf)
        try {
            val keySpec = SecretKeySpec(key, "AES")
            val cipher = Cipher.getInstance(TRANSFORMATION)
            val encSize = header.chunkSize + TAG_SIZE

            var current = ByteArray(encSize)
            var next = ByteArray(encSize)
            var currentLen = readFully(input, current)
            var consumed = Header.SIZE.toLong() + currentLen
            var index = 0L

            while (true) {
                if (isCancelled()) throw CancellationException("Отменено")
                if (currentLen < TAG_SIZE) throw CorruptedFileException()
                val nextLen = if (currentLen == encSize) readFully(input, next) else 0
                val last = nextLen == 0

                cipher.init(
                    Cipher.DECRYPT_MODE,
                    keySpec,
                    GCMParameterSpec(TAG_SIZE * 8, nonce(header.noncePrefix, index)),
                )
                cipher.updateAAD(headerBytes)
                cipher.updateAAD(byteArrayOf(if (last) 1 else 0))
                val plain = try {
                    cipher.doFinal(current, 0, currentLen)
                } catch (e: BadPaddingException) { // в т.ч. AEADBadTagException
                    throw if (index == 0L) WrongPasswordOrCorruptedException() else CorruptedFileException()
                }
                output.write(plain)
                plain.fill(0)
                onProgress(consumed)

                if (last) break
                val tmp = current; current = next; next = tmp
                currentLen = nextLen
                consumed += nextLen
                index++
            }
            output.flush()
        } finally {
            key.fill(0)
        }
    }

    private fun nonce(prefix: ByteArray, index: Long): ByteArray {
        if (index > 0xFFFF_FFFFL) throw FileCryptoException("Файл слишком большой для этого размера блока.")
        val n = ByteArray(12)
        System.arraycopy(prefix, 0, n, 0, Header.NONCE_PREFIX_SIZE)
        n[8] = (index ushr 24).toByte()
        n[9] = (index ushr 16).toByte()
        n[10] = (index ushr 8).toByte()
        n[11] = index.toByte()
        return n
    }

    /** Читает, пока буфер не заполнится или не кончится поток. Возвращает число прочитанных байт. */
    private fun readFully(input: InputStream, buffer: ByteArray): Int {
        var offset = 0
        while (offset < buffer.size) {
            val n = input.read(buffer, offset, buffer.size - offset)
            if (n < 0) break
            offset += n
        }
        return offset
    }
}
