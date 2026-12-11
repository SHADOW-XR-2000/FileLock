package app.filelock.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Random
import java.util.concurrent.CancellationException

class FileCryptoTest {

    /** Быстрый «KDF» для тестов формата: настоящий Argon2 проверяется отдельно. */
    private val fastDeriver = KeyDeriver { password, salt, _ ->
        MessageDigest.getInstance("SHA-256").apply {
            update(salt)
            update(String(password).toByteArray(Charsets.UTF_8))
        }.digest()
    }

    private val params = KdfParams(memoryKiB = 1024, iterations = 1, parallelism = 1)
    private val chunk = FileCrypto.MIN_CHUNK_SIZE // 4096, чтобы часто попадать на границы блоков
    private val password = "correct horse battery staple".toCharArray()

    private fun randomBytes(size: Int, seed: Long = 1): ByteArray =
        ByteArray(size).also { Random(seed).nextBytes(it) }

    private fun encrypt(data: ByteArray, pw: CharArray = password): ByteArray {
        val out = ByteArrayOutputStream()
        FileCrypto.encrypt(
            ByteArrayInputStream(data), out, pw,
            kdfParams = params, chunkSize = chunk, deriver = fastDeriver,
        )
        return out.toByteArray()
    }

    private fun decrypt(data: ByteArray, pw: CharArray = password): ByteArray {
        val out = ByteArrayOutputStream()
        FileCrypto.decrypt(ByteArrayInputStream(data), out, pw, deriver = fastDeriver)
        return out.toByteArray()
    }

    private inline fun <reified T : Throwable> assertThrows(block: () -> Unit): T {
        try {
            block()
        } catch (e: Throwable) {
            if (e is T) return e
            throw AssertionError("Ожидалось ${T::class.java.simpleName}, получено $e", e)
        }
        fail("Ожидалось ${T::class.java.simpleName}, но исключения не было")
        throw IllegalStateException()
    }

    @Test
    fun roundTripOnBoundarySizes() {
        val sizes = listOf(
            0, 1, 15, 16, 17, chunk - 1, chunk, chunk + 1,
            2 * chunk - 1, 2 * chunk, 2 * chunk + 1, 3 * chunk + 17, 10 * chunk,
        )
        for (size in sizes) {
            val plain = randomBytes(size, seed = size.toLong())
            assertArrayEquals("размер $size", plain, decrypt(encrypt(plain)))
        }
    }

    @Test
    fun encryptedSizeMatchesFormat() {
        // заголовок + по 16 байт тега на каждый блок; пустой файл — всё равно один блок
        assertEquals(Header.SIZE_V2 + 16, encrypt(ByteArray(0)).size)
        assertEquals(Header.SIZE_V2 + 100 + 16, encrypt(ByteArray(100)).size)
        assertEquals(Header.SIZE_V2 + 2 * chunk + 2 * 16, encrypt(ByteArray(2 * chunk)).size)
        assertEquals(Header.SIZE_V2 + chunk + 1 + 2 * 16, encrypt(ByteArray(chunk + 1)).size)
    }

    @Test
    fun sameInputGivesDifferentOutput() {
        val plain = randomBytes(1000)
        assertNotEquals(encrypt(plain).toList(), encrypt(plain).toList())
    }

    @Test
    fun ciphertextDoesNotContainPlaintext() {
        val marker = "SECRET-MARKER-SECRET-MARKER".toByteArray()
        val enc = encrypt(marker + ByteArray(500))
        val text = String(enc, Charsets.ISO_8859_1)
        assertTrue(!text.contains("SECRET-MARKER"))
    }

    @Test
    fun wrongPasswordIsRejected() {
        val enc = encrypt(randomBytes(3 * chunk))
        assertThrows<WrongPasswordOrCorruptedException> { decrypt(enc, "wrong".toCharArray()) }
    }

    @Test
    fun emptyPasswordWorksAsAnyOtherPasswordWouldButDoesNotMatchOthers() {
        val enc = encrypt(randomBytes(10), pw = CharArray(0))
        assertEquals(10, decrypt(enc, CharArray(0)).size)
        assertThrows<WrongPasswordOrCorruptedException> { decrypt(enc, password) }
    }

    @Test
    fun flippedBitInAnyBlockIsDetected() {
        val enc = encrypt(randomBytes(3 * chunk + 5))
        // по одному биту в каждом блоке и в теге последнего
        val positions = listOf(Header.SIZE_V2, Header.SIZE_V2 + chunk + 16 + 7, Header.SIZE_V2 + 2 * (chunk + 16) + 100, enc.size - 1)
        for (pos in positions) {
            val bad = enc.copyOf().also { it[pos] = (it[pos].toInt() xor 0x01).toByte() }
            assertThrows<FileCryptoException> { decrypt(bad) }
        }
    }

    @Test
    fun truncationIsDetected() {
        val full = encrypt(randomBytes(3 * chunk + 5))
        val blockLen = chunk + 16
        // отрезан хвост посередине блока, ровно по границе блока, вместе с последним блоком, вплоть до одного заголовка
        val cuts = listOf(
            full.size - 1,
            Header.SIZE_V2 + 3 * blockLen,
            Header.SIZE_V2 + 2 * blockLen,
            Header.SIZE_V2 + blockLen,
            Header.SIZE_V2 + 5,
            Header.SIZE_V2,
        )
        for (len in cuts) {
            assertThrows<FileCryptoException> { decrypt(full.copyOf(len)) }
        }
    }

    @Test
    fun truncationOnBlockBoundaryOfExactMultipleIsDetected() {
        val full = encrypt(randomBytes(2 * chunk))
        val blockLen = chunk + 16
        assertEquals(Header.SIZE_V2 + 2 * blockLen, full.size)
        assertThrows<FileCryptoException> { decrypt(full.copyOf(Header.SIZE_V2 + blockLen)) }
    }

    @Test
    fun swappedBlocksAreDetected() {
        val enc = encrypt(randomBytes(4 * chunk))
        val blockLen = chunk + 16
        val bad = enc.copyOf()
        val b1 = enc.copyOfRange(Header.SIZE_V2 + blockLen, Header.SIZE_V2 + 2 * blockLen)
        val b2 = enc.copyOfRange(Header.SIZE_V2 + 2 * blockLen, Header.SIZE_V2 + 3 * blockLen)
        System.arraycopy(b2, 0, bad, Header.SIZE_V2 + blockLen, blockLen)
        System.arraycopy(b1, 0, bad, Header.SIZE_V2 + 2 * blockLen, blockLen)
        assertThrows<FileCryptoException> { decrypt(bad) }
    }

    @Test
    fun appendedGarbageIsDetected() {
        val enc = encrypt(randomBytes(chunk + 10))
        assertThrows<FileCryptoException> { decrypt(enc + randomBytes(40, seed = 9)) }
    }

    @Test
    fun headerTamperingIsDetected() {
        val enc = encrypt(randomBytes(2 * chunk))
        // Каждая правка оставляет поле в допустимых границах, так что работает именно проверка AAD:
        // соль Argon2, соль файла, префикс nonce, размер блока (4096 -> 4352), память KDF (1024 -> 1280 КиБ).
        val edits = mapOf(
            "соль Argon2" to 20,
            "соль файла" to 35,
            "nonce" to 50,
            "chunkSize" to 57,
            "память KDF" to 8,
        )
        for ((name, pos) in edits) {
            val bad = enc.copyOf().also { it[pos] = (it[pos].toInt() xor 0x01).toByte() }
            try {
                decrypt(bad)
                fail("Подмена поля «$name» не обнаружена")
            } catch (_: FileCryptoException) {
                // ожидаемо: любой из подтипов
            }
        }
    }

    @Test
    fun absurdKdfParametersInHeaderAreRejectedBeforeAllocatingMemory() {
        val enc = encrypt(randomBytes(10))
        val bad = enc.copyOf()
        // память Argon2 = 0x7FFFFFFF КиБ (≈2 ТиБ)
        bad[6] = 0x7F; bad[7] = 0xFF.toByte(); bad[8] = 0xFF.toByte(); bad[9] = 0xFF.toByte()
        assertThrows<CorruptedFileException> { decrypt(bad) }
    }

    @Test
    fun foreignFilesAreRecognised() {
        assertThrows<NotEncryptedFileException> { decrypt(ByteArray(0)) }
        assertThrows<NotEncryptedFileException> { decrypt(ByteArray(10)) }
        assertThrows<NotEncryptedFileException> { decrypt(randomBytes(500)) }
        assertThrows<NotEncryptedFileException> { decrypt("PK\u0003\u0004".toByteArray() + ByteArray(100)) }
    }

    @Test
    fun newerFormatVersionIsReported() {
        val enc = encrypt(randomBytes(10)).also { it[4] = 3 }
        assertThrows<UnsupportedVersionException> { decrypt(enc) }
        val zero = encrypt(randomBytes(10)).also { it[4] = 0 }
        assertThrows<UnsupportedVersionException> { decrypt(zero) }
    }

    @Test
    fun progressIsMonotonicAndReachesTotal() {
        val plain = randomBytes(3 * chunk + 123)
        val encProgress = mutableListOf<Long>()
        val encOut = ByteArrayOutputStream()
        FileCrypto.encrypt(
            ByteArrayInputStream(plain), encOut, password,
            kdfParams = params, chunkSize = chunk, deriver = fastDeriver,
            onProgress = { encProgress += it },
        )
        assertEquals(plain.size.toLong(), encProgress.last())
        assertEquals(encProgress.sorted(), encProgress)

        val decProgress = mutableListOf<Long>()
        FileCrypto.decrypt(
            ByteArrayInputStream(encOut.toByteArray()), ByteArrayOutputStream(), password,
            deriver = fastDeriver, onProgress = { decProgress += it },
        )
        assertEquals(encOut.size().toLong(), decProgress.last())
        assertEquals(decProgress.sorted(), decProgress)
    }

    @Test
    fun cancellationStopsWork() {
        val plain = randomBytes(5 * chunk)
        var calls = 0
        assertThrows<CancellationException> {
            FileCrypto.encrypt(
                ByteArrayInputStream(plain), ByteArrayOutputStream(), password,
                kdfParams = params, chunkSize = chunk, deriver = fastDeriver,
                isCancelled = { ++calls > 2 },
            )
        }
    }

    @Test
    fun passwordArrayIsNotModifiedByEncryption() {
        val pw = "пароль-123".toCharArray()
        val copy = pw.copyOf()
        encrypt(randomBytes(10), pw)
        assertArrayEquals(copy, pw)
    }

    // ---- настоящий Argon2id ----

    @Test
    fun realArgon2RoundTripWithDefaultParameters() {
        val plain = randomBytes(2 * FileCrypto.DEFAULT_CHUNK_SIZE + 777)
        val enc = ByteArrayOutputStream().also {
            FileCrypto.encrypt(ByteArrayInputStream(plain), it, "пароль".toCharArray())
        }.toByteArray()
        val dec = ByteArrayOutputStream().also {
            FileCrypto.decrypt(ByteArrayInputStream(enc), it, "пароль".toCharArray())
        }.toByteArray()
        assertArrayEquals(plain, dec)
        assertThrows<WrongPasswordOrCorruptedException> {
            FileCrypto.decrypt(ByteArrayInputStream(enc), ByteArrayOutputStream(), "Пароль".toCharArray())
        }
    }

    @Test
    fun argon2IsDeterministicAndSensitiveToEveryInput() {
        val salt = ByteArray(16) { it.toByte() }
        val p = KdfParams(1024, 2, 2)
        val base = Argon2idDeriver.derive("pw".toCharArray(), salt, p)
        assertEquals(32, base.size)
        assertArrayEquals(base, Argon2idDeriver.derive("pw".toCharArray(), salt, p))
        assertNotEquals(base.toList(), Argon2idDeriver.derive("pw2".toCharArray(), salt, p).toList())
        assertNotEquals(base.toList(), Argon2idDeriver.derive("pw".toCharArray(), ByteArray(16), p).toList())
        assertNotEquals(base.toList(), Argon2idDeriver.derive("pw".toCharArray(), salt, KdfParams(1024, 3, 2)).toList())
    }

    @Test
    fun passwordIsUnicodeNormalised() {
        val salt = ByteArray(16) { 7 }
        val p = KdfParams(1024, 1, 1)
        val composed = "café".toCharArray()      // é одним символом
        val decomposed = "café".toCharArray()   // e + комбинируемый акцент
        assertArrayEquals(
            Argon2idDeriver.derive(composed, salt, p),
            Argon2idDeriver.derive(decomposed, salt, p),
        )
    }

    // ---- имена файлов ----

    @Test
    fun fileNames() {
        assertEquals("photo.jpg.flk", FileNames.encryptedName("photo.jpg"))
        assertEquals("photo.jpg", FileNames.decryptedName("photo.jpg.flk"))
        assertEquals("photo.jpg", FileNames.decryptedName("photo.jpg.FLK"))
        assertEquals("a.txt.dec", FileNames.decryptedName("a.txt"))
        assertEquals(".flk.dec", FileNames.decryptedName(".flk"))
    }

    @Test
    fun humanSize() {
        assertEquals("—", FileNames.humanSize(-1))
        assertEquals("0 Б", FileNames.humanSize(0))
        assertEquals("1023 Б", FileNames.humanSize(1023))
        assertEquals("1.0 КБ", FileNames.humanSize(1024))
        assertEquals("1.5 КБ", FileNames.humanSize(1536))
        assertEquals("5.0 МБ", FileNames.humanSize(5L * 1024 * 1024))
        assertEquals("2.0 ГБ", FileNames.humanSize(2L * 1024 * 1024 * 1024))
        assertEquals("1024.0 ТБ", FileNames.humanSize(1024L * 1024 * 1024 * 1024 * 1024))
    }
}
