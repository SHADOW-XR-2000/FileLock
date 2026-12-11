package app.filelock.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Random
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class SessionTest {

    private class CountingDeriver : KeyDeriver {
        val calls = AtomicInteger()
        override fun derive(password: CharArray, salt: ByteArray, params: KdfParams): ByteArray {
            calls.incrementAndGet()
            return MessageDigest.getInstance("SHA-256").apply {
                update(salt)
                update(String(password).toByteArray(Charsets.UTF_8))
            }.digest()
        }
    }

    private val params = KdfParams(memoryKiB = 1024, iterations = 1, parallelism = 1)
    private val password = "correct horse".toCharArray()

    private fun randomBytes(size: Int, seed: Long = 7): ByteArray =
        ByteArray(size).also { Random(seed).nextBytes(it) }

    private fun FileCryptoSession.enc(
        data: ByteArray,
        chunk: Int = FileCrypto.MIN_CHUNK_SIZE,
        hint: Long = -1,
        pool: ExecutorService? = null,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        if (pool == null) {
            encrypt(ByteArrayInputStream(data), out, chunk, hint)
        } else {
            encrypt(ByteArrayInputStream(data), out, chunk, hint, pool, maxInFlight = 8)
        }
        return out.toByteArray()
    }

    private fun FileCryptoSession.dec(data: ByteArray, pool: ExecutorService? = null): ByteArray {
        val out = ByteArrayOutputStream()
        if (pool == null) decrypt(ByteArrayInputStream(data), out)
        else decrypt(ByteArrayInputStream(data), out, pool, maxInFlight = 8)
        return out.toByteArray()
    }

    // ---- ключи: Argon2 один раз на пачку ----

    @Test
    fun argon2IsComputedOncePerBatchOnEncryptAndOnDecrypt() {
        val counting = CountingDeriver()
        val files = (0 until 20).map { randomBytes(100 + it * 37, seed = it.toLong()) }

        val encrypted = FileCryptoSession(password, params, counting).use { s -> files.map { s.enc(it) } }
        assertEquals("шифрование 20 файлов", 1, counting.calls.get())

        counting.calls.set(0)
        FileCryptoSession(password, deriver = counting).use { s ->
            encrypted.forEachIndexed { i, e -> assertArrayEquals(files[i], s.dec(e)) }
        }
        assertEquals("расшифровка 20 файлов", 1, counting.calls.get())
    }

    @Test
    fun differentSessionsUseDifferentArgonSalts() {
        val counting = CountingDeriver()
        val a = FileCryptoSession(password, params, counting).use { it.enc(randomBytes(10)) }
        val b = FileCryptoSession(password, params, counting).use { it.enc(randomBytes(10)) }
        assertEquals(2, counting.calls.get())
        assertNotEquals(a.copyOfRange(15, 31).toList(), b.copyOfRange(15, 31).toList())
    }

    @Test
    fun everyFileGetsItsOwnFileSaltAndKey() {
        val plain = randomBytes(5000)
        FileCryptoSession(password, params, CountingDeriver()).use { s ->
            val one = s.enc(plain)
            val two = s.enc(plain)
            // соль Argon2 общая, соль файла разная
            assertEquals(one.copyOfRange(15, 31).toList(), two.copyOfRange(15, 31).toList())
            assertNotEquals(one.copyOfRange(31, 47).toList(), two.copyOfRange(31, 47).toList())
            // одинаковые данные → разный шифртекст
            assertNotEquals(one.copyOfRange(Header.SIZE_V2, one.size).toList(), two.copyOfRange(Header.SIZE_V2, two.size).toList())
        }
    }

    @Test
    fun closedSessionRefusesWork() {
        val s = FileCryptoSession(password, params, CountingDeriver())
        s.close()
        try {
            s.enc(randomBytes(10))
            fail("закрытая сессия не должна работать")
        } catch (_: IllegalStateException) {
        }
    }

    // ---- совместимость с форматом версии 1 ----

    /** Записывает файл версии 1 строго по спецификации, независимо от кода программы. */
    private fun encryptV1(plain: ByteArray, pw: CharArray, deriver: KeyDeriver, chunk: Int): ByteArray {
        val salt = ByteArray(16).also { Random(3).nextBytes(it) }
        val prefix = ByteArray(8).also { Random(4).nextBytes(it) }
        val header = ByteBuffer.allocate(43)
            .put("FLCK".toByteArray()).put(1).put(1)
            .putInt(params.memoryKiB).putInt(params.iterations).put(params.parallelism.toByte())
            .put(salt).put(prefix).putInt(chunk)
            .array()
        val key = SecretKeySpec(deriver.derive(pw, salt, params), "AES")
        val out = ByteArrayOutputStream()
        out.write(header)
        val blocks = maxOf(1, (plain.size + chunk - 1) / chunk)
        for (i in 0 until blocks) {
            val part = plain.copyOfRange(i * chunk, minOf(plain.size, (i + 1) * chunk))
            val nonce = ByteBuffer.allocate(12).put(prefix).putInt(i).array()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
            cipher.updateAAD(header)
            cipher.updateAAD(byteArrayOf(if (i == blocks - 1) 1 else 0))
            out.write(cipher.doFinal(part))
        }
        return out.toByteArray()
    }

    @Test
    fun version1FilesStillDecrypt() {
        val deriver = CountingDeriver()
        for (size in listOf(0, 1, 4095, 4096, 4097, 10 * 4096 + 5)) {
            val plain = randomBytes(size, seed = size.toLong())
            val v1 = encryptV1(plain, password, deriver, chunk = 4096)
            FileCryptoSession(password, deriver = deriver).use { s ->
                assertArrayEquals("v1, размер $size", plain, s.dec(v1))
            }
        }
    }

    @Test
    fun version1WrongPasswordAndTamperingAreDetected() {
        val deriver = CountingDeriver()
        val v1 = encryptV1(randomBytes(3 * 4096), password, deriver, chunk = 4096)
        FileCryptoSession("nope".toCharArray(), deriver = deriver).use { s ->
            try { s.dec(v1); fail() } catch (_: WrongPasswordOrCorruptedException) {}
        }
        val bad = v1.copyOf().also { it[43 + 4096 + 20 + 5] = (it[43 + 4096 + 20 + 5].toInt() xor 1).toByte() }
        FileCryptoSession(password, deriver = deriver).use { s ->
            try { s.dec(bad); fail() } catch (_: CorruptedFileException) {}
        }
    }

    // ---- параллельный конвейер ----

    @Test
    fun parallelAndSerialPipelinesAreInterchangeable() {
        val pool = Executors.newFixedThreadPool(4)
        try {
            val plain = randomBytes(3 * 1024 * 1024 + 777)
            FileCryptoSession(password, params, CountingDeriver()).use { s ->
                val chunk = 64 * 1024
                val parallelEnc = s.enc(plain, chunk, pool = pool)
                val serialEnc = s.enc(plain, chunk)
                assertEquals(parallelEnc.size, serialEnc.size)
                assertArrayEquals(plain, s.dec(parallelEnc))                 // параллельно → последовательно
                assertArrayEquals(plain, s.dec(serialEnc, pool))             // последовательно → параллельно
                assertArrayEquals(plain, s.dec(parallelEnc, pool))           // параллельно → параллельно
            }
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun parallelDecryptionReportsTheFirstErrorInFileOrder() {
        val pool = Executors.newFixedThreadPool(4)
        try {
            FileCryptoSession(password, params, CountingDeriver()).use { s ->
                val chunk = FileCrypto.MIN_CHUNK_SIZE
                val enc = s.enc(randomBytes(40 * chunk), chunk)
                val block = chunk + 16
                // повреждены блок 0 и блок 30: ошибка должна быть про блок 0 (как при последовательной работе)
                val bad = enc.copyOf()
                bad[Header.SIZE_V2 + 10] = (bad[Header.SIZE_V2 + 10].toInt() xor 1).toByte()
                bad[Header.SIZE_V2 + 30 * block + 10] = (bad[Header.SIZE_V2 + 30 * block + 10].toInt() xor 1).toByte()
                try { s.dec(bad, pool); fail() } catch (_: WrongPasswordOrCorruptedException) {}

                // повреждён только блок 30 → «файл повреждён»
                val bad2 = enc.copyOf()
                bad2[Header.SIZE_V2 + 30 * block + 10] = (bad2[Header.SIZE_V2 + 30 * block + 10].toInt() xor 1).toByte()
                try { s.dec(bad2, pool); fail() } catch (_: CorruptedFileException) {}
            }
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun parallelTruncationIsDetected() {
        val pool = Executors.newFixedThreadPool(3)
        try {
            FileCryptoSession(password, params, CountingDeriver()).use { s ->
                val chunk = FileCrypto.MIN_CHUNK_SIZE
                val enc = s.enc(randomBytes(25 * chunk + 5), chunk)
                val block = chunk + 16
                for (len in listOf(enc.size - 1, Header.SIZE_V2 + 24 * block, Header.SIZE_V2 + 10 * block, Header.SIZE_V2)) {
                    try { s.dec(enc.copyOf(len), pool); fail("обрезка до $len байт не обнаружена") } catch (_: FileCryptoException) {}
                }
            }
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun cancellationInParallelModeLeavesPoolUsable() {
        val pool = Executors.newFixedThreadPool(4)
        try {
            FileCryptoSession(password, params, CountingDeriver()).use { s ->
                var calls = 0
                try {
                    s.encrypt(
                        ByteArrayInputStream(randomBytes(200 * 4096)), ByteArrayOutputStream(),
                        4096, -1, pool, 8, isCancelled = { ++calls > 20 },
                    )
                    fail("ожидалась отмена")
                } catch (_: CancellationException) {
                }
                // после отмены пул и сессия работают
                val plain = randomBytes(50_000)
                assertArrayEquals(plain, s.dec(s.enc(plain, pool = pool), pool))
            }
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun progressIsMonotonicAndExactInParallelMode() {
        val pool = Executors.newFixedThreadPool(4)
        try {
            FileCryptoSession(password, params, CountingDeriver()).use { s ->
                val plain = randomBytes(1_000_000)
                val seen = mutableListOf<Long>()
                val out = ByteArrayOutputStream()
                s.encrypt(ByteArrayInputStream(plain), out, 16 * 1024, -1, pool, 8, onProgress = { seen += it })
                assertEquals(plain.size.toLong(), seen.last())
                assertEquals(seen.sorted(), seen)

                val seenDec = mutableListOf<Long>()
                s.decrypt(ByteArrayInputStream(out.toByteArray()), ByteArrayOutputStream(), pool, 8, onProgress = { seenDec += it })
                assertEquals(out.size().toLong(), seenDec.last())
                assertEquals(seenDec.sorted(), seenDec)
            }
        } finally {
            pool.shutdownNow()
        }
    }

    // ---- подсказка размера: маленькие файлы не тянут мегабайтные буферы ----

    @Test
    fun sizeHintShrinksChunkForSmallFiles() {
        FileCryptoSession(password, params, CountingDeriver()).use { s ->
            val plain = randomBytes(1000)
            val enc = s.enc(plain, chunk = FileCrypto.DEFAULT_CHUNK_SIZE, hint = 1000)
            assertEquals(FileCrypto.MIN_CHUNK_SIZE, ByteBuffer.wrap(enc, 55, 4).int)
            assertEquals(Header.SIZE_V2 + 1000 + 16, enc.size)
            assertArrayEquals(plain, s.dec(enc))

            // подсказка больше блока ничего не меняет
            val big = s.enc(randomBytes(10), chunk = FileCrypto.MIN_CHUNK_SIZE * 2, hint = 1L shl 40)
            assertEquals(FileCrypto.MIN_CHUNK_SIZE * 2, ByteBuffer.wrap(big, 55, 4).int)
        }
    }

    @Test
    fun wrongSizeHintIsHarmless() {
        FileCryptoSession(password, params, CountingDeriver()).use { s ->
            val plain = randomBytes(100_000)
            val lied = s.enc(plain, chunk = FileCrypto.DEFAULT_CHUNK_SIZE, hint = 10)
            assertArrayEquals(plain, s.dec(lied))
            val zero = s.enc(ByteArray(0), hint = 0)
            assertEquals(0, s.dec(zero).size)
        }
    }

    // ---- HKDF ----

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    @Test
    fun hkdfMatchesRfc5869TestCase1() {
        val ikm = ByteArray(22) { 0x0b }
        val salt = hex("000102030405060708090a0b0c")
        val info = hex("f0f1f2f3f4f5f6f7f8f9")
        assertArrayEquals(
            hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"),
            Hkdf.extract(salt, ikm),
        )
        assertArrayEquals(
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
            Hkdf.derive(ikm, salt, info, 42),
        )
    }

    @Test
    fun hkdfMatchesRfc5869TestCase3EmptySaltAndInfo() {
        val ikm = ByteArray(22) { 0x0b }
        assertArrayEquals(
            hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
            Hkdf.derive(ikm, ByteArray(0), ByteArray(0), 42),
        )
    }
}
