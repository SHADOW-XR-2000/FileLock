package app.filelock.core

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.ArrayDeque
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executor
import java.util.concurrent.FutureTask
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
 * Формат файла версии 2 (все числа big-endian):
 *
 *   offset size  поле
 *   0      4     магическая строка "FLCK"
 *   4      1     версия формата (2)
 *   5      1     KDF (1 = Argon2id)
 *   6      4     память Argon2, КиБ
 *   10     4     число проходов Argon2
 *   14     1     параллелизм Argon2
 *   15     16    соль Argon2 (одна на всю пачку файлов, зашифрованных за один запуск)
 *   31     16    соль файла (своя у каждого файла)
 *   47     8     случайный префикс nonce
 *   55     4     размер блока открытого текста, байт
 *   59     ...   блоки: AES-256-GCM(ciphertext) || tag(16)
 *
 * Ключи: мастер-ключ = Argon2id(пароль, соль Argon2); ключ файла = HKDF-SHA256(мастер-ключ,
 * соль файла, "FileLock v2 file key"). Благодаря этому тяжёлый Argon2 считается один раз на пачку,
 * а у каждого файла всё равно свой независимый ключ.
 *
 * Nonce блока = префикс(8) || номер блока(4). AAD каждого блока = весь заголовок || флаг
 * «последний блок»(1). Заголовок в AAD защищает параметры, номер блока в nonce — от перестановки
 * блоков, флаг последнего блока — от обрезания файла.
 *
 * Версия 1 (только чтение): заголовок 43 байта без соли файла, ключ файла = Argon2id(пароль, соль) напрямую.
 */
internal class Header(
    val version: Int,
    val kdf: KdfParams,
    val kdfSalt: ByteArray,
    /** Только у версии 2. */
    val fileSalt: ByteArray?,
    val noncePrefix: ByteArray,
    val chunkSize: Int,
    /** Заголовок в точности так, как он лежит в файле (входит в AAD). */
    val raw: ByteArray,
) {
    val size: Int get() = raw.size

    companion object {
        val MAGIC = byteArrayOf('F'.code.toByte(), 'L'.code.toByte(), 'C'.code.toByte(), 'K'.code.toByte())
        const val KDF_ARGON2ID: Byte = 1
        const val SALT_SIZE = 16
        const val NONCE_PREFIX_SIZE = 8
        const val SIZE_V1 = 4 + 1 + 1 + 4 + 4 + 1 + SALT_SIZE + NONCE_PREFIX_SIZE + 4 // 43
        const val SIZE_V2 = SIZE_V1 + SALT_SIZE // 59
        const val CURRENT_VERSION = 2
        private const val COMMON_PREFIX = 6 // магия, версия, KDF

        fun create(
            kdf: KdfParams,
            kdfSalt: ByteArray,
            fileSalt: ByteArray,
            noncePrefix: ByteArray,
            chunkSize: Int,
        ): Header {
            val buf = ByteBuffer.allocate(SIZE_V2) // big-endian по умолчанию
            buf.put(MAGIC)
            buf.put(CURRENT_VERSION.toByte())
            buf.put(KDF_ARGON2ID)
            buf.putInt(kdf.memoryKiB)
            buf.putInt(kdf.iterations)
            buf.put(kdf.parallelism.toByte())
            buf.put(kdfSalt)
            buf.put(fileSalt)
            buf.put(noncePrefix)
            buf.putInt(chunkSize)
            return Header(CURRENT_VERSION, kdf, kdfSalt, fileSalt, noncePrefix, chunkSize, buf.array())
        }

        fun read(input: InputStream): Header {
            val head = ByteArray(COMMON_PREFIX)
            if (readFully(input, head) < COMMON_PREFIX) throw NotEncryptedFileException()
            for (i in MAGIC.indices) if (head[i] != MAGIC[i]) throw NotEncryptedFileException()
            val version = head[4].toInt() and 0xFF
            if (version < 1 || version > CURRENT_VERSION) throw UnsupportedVersionException()
            if (head[5] != KDF_ARGON2ID) throw UnsupportedVersionException()

            val raw = ByteArray(if (version == 1) SIZE_V1 else SIZE_V2)
            System.arraycopy(head, 0, raw, 0, COMMON_PREFIX)
            if (readFully(input, raw, COMMON_PREFIX, raw.size - COMMON_PREFIX) < raw.size - COMMON_PREFIX) {
                throw NotEncryptedFileException()
            }

            val buf = ByteBuffer.wrap(raw)
            buf.position(COMMON_PREFIX)
            val memory = buf.getInt()
            val iterations = buf.getInt()
            val parallelism = buf.get().toInt() and 0xFF
            val kdfSalt = ByteArray(SALT_SIZE).also { buf.get(it) }
            val fileSalt = if (version >= 2) ByteArray(SALT_SIZE).also { buf.get(it) } else null
            val prefix = ByteArray(NONCE_PREFIX_SIZE).also { buf.get(it) }
            val chunkSize = buf.getInt()

            val kdf = KdfParams(memory, iterations, parallelism)
            if (!kdf.isValid()) throw CorruptedFileException("Заголовок файла повреждён (параметры ключа).")
            if (chunkSize !in FileCrypto.MIN_CHUNK_SIZE..FileCrypto.MAX_CHUNK_SIZE) {
                throw CorruptedFileException("Заголовок файла повреждён (размер блока).")
            }
            return Header(version, kdf, kdfSalt, fileSalt, prefix, chunkSize, raw)
        }
    }
}

/** Результат работы над одним блоком; буферы возвращаются в пул после записи. */
private class Block(val data: ByteArray, val dataLen: Int, val inBuf: ByteArray, val srcLen: Int)

/** Пул буферов. Используется только потоком ввода-вывода, поэтому без синхронизации. */
private class BufferPool(private val size: Int) {
    private val free = ArrayDeque<ByteArray>()
    fun acquire(): ByteArray = free.pollFirst() ?: ByteArray(size)
    fun release(buffer: ByteArray) {
        free.addFirst(buffer)
    }
}

/**
 * Отдаёт блоки на обработку исполнителю и возвращает результаты строго по порядку.
 * Не более [maxInFlight] блоков в работе одновременно, поэтому память ограничена.
 * С исполнителем «в том же потоке» и maxInFlight = 1 работает как обычный последовательный цикл.
 */
private class OrderedPipeline(private val executor: Executor, private val maxInFlight: Int) {
    private val inFlight = ArrayDeque<FutureTask<Block>>()

    fun submit(task: Callable<Block>, sink: (Block) -> Unit) {
        val future = FutureTask(task)
        executor.execute(future)
        inFlight.addLast(future)
        while (inFlight.size >= maxInFlight) take(sink)
    }

    fun drain(sink: (Block) -> Unit) {
        while (inFlight.isNotEmpty()) take(sink)
    }

    fun cancelAll() {
        for (future in inFlight) future.cancel(true)
        inFlight.clear()
    }

    private fun take(sink: (Block) -> Unit) {
        val future = inFlight.removeFirst()
        val block = try {
            future.get()
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        }
        sink(block)
    }
}

internal val DIRECT_EXECUTOR = Executor { it.run() }

private val CIPHER = object : ThreadLocal<Cipher>() {
    // ThreadLocal.withInitial есть только с Android API 26, а minSdk у приложения 24.
    override fun initialValue(): Cipher = Cipher.getInstance("AES/GCM/NoPadding")
}

private val FILE_KEY_INFO = "FileLock v2 file key".toByteArray(Charsets.UTF_8)

/**
 * Сессия шифрования: хранит пароль и результаты Argon2id, поэтому для пачки файлов тяжёлый расчёт
 * ключа делается один раз. Потокобезопасна: один экземпляр можно использовать из нескольких потоков.
 * После [close] пароль и ключи стираются; закрывать нужно после завершения всех операций.
 *
 * Для больших файлов можно передать [Executor] с несколькими потоками: блоки независимы
 * (номер блока входит в nonce), поэтому шифруются и расшифровываются параллельно,
 * а запись идёт строго по порядку.
 */
class FileCryptoSession(
    password: CharArray,
    private val kdfParams: KdfParams = KdfParams.DEFAULT,
    private val deriver: KeyDeriver = Argon2idDeriver,
    private val random: SecureRandom = SecureRandom(),
) : AutoCloseable {

    init {
        require(kdfParams.isValid()) { "Недопустимые параметры KDF" }
    }

    private val password: CharArray = password.copyOf()
    private val lock = Any()
    private val masterKeys = HashMap<String, ByteArray>()
    private var encryptSalt: ByteArray? = null
    private var encryptMaster: ByteArray? = null
    private var closed = false

    /**
     * @param sizeHint размер источника, если известен: у маленьких файлов блок уменьшается,
     *   и на каждый файл не выделяются лишние мегабайты. Неверная подсказка безопасна.
     * @param executor где шифровать блоки; по умолчанию в вызывающем потоке.
     * @param maxInFlight сколько блоков может одновременно быть в работе (для пула из N потоков разумно 2*N).
     * @param isCancelled опрашивается между блоками; true → CancellationException.
     * @param onProgress получает число уже записанных байт источника.
     */
    fun encrypt(
        input: InputStream,
        output: OutputStream,
        chunkSize: Int = FileCrypto.DEFAULT_CHUNK_SIZE,
        sizeHint: Long = -1,
        executor: Executor = DIRECT_EXECUTOR,
        maxInFlight: Int = 1,
        isCancelled: () -> Boolean = { false },
        onProgress: (Long) -> Unit = {},
    ) {
        require(chunkSize in FileCrypto.MIN_CHUNK_SIZE..FileCrypto.MAX_CHUNK_SIZE) { "Недопустимый размер блока" }
        require(maxInFlight >= 1)

        val chunk = if (sizeHint in 0 until chunkSize) {
            minOf(chunkSize.toLong(), maxOf(FileCrypto.MIN_CHUNK_SIZE.toLong(), sizeHint + 1)).toInt()
        } else {
            chunkSize
        }

        val (kdfSalt, master) = encryptionMasterKey()
        val fileSalt = ByteArray(Header.SALT_SIZE).also(random::nextBytes)
        val noncePrefix = ByteArray(Header.NONCE_PREFIX_SIZE).also(random::nextBytes)
        val header = Header.create(kdfParams, kdfSalt, fileSalt, noncePrefix, chunk)
        val fileKey = fileKey(header, master)
        try {
            val keySpec = SecretKeySpec(fileKey, "AES")
            val aadMid = header.raw + byteArrayOf(0)
            val aadLast = header.raw + byteArrayOf(1)
            val inPool = BufferPool(chunk)
            val outPool = BufferPool(chunk + TAG_SIZE)
            val pipeline = OrderedPipeline(executor, maxInFlight)

            var written = 0L
            val sink: (Block) -> Unit = { block ->
                output.write(block.data, 0, block.dataLen)
                written += block.srcLen
                outPool.release(block.data)
                inPool.release(block.inBuf)
                onProgress(written)
            }

            try {
                output.write(header.raw)
                var current = inPool.acquire()
                var currentLen = readFully(input, current)
                var index = 0L
                while (true) {
                    if (isCancelled()) throw CancellationException("Отменено")
                    // Заглядываем на блок вперёд, чтобы знать, последний ли текущий.
                    var next: ByteArray? = null
                    var nextLen = 0
                    if (currentLen == chunk) {
                        val candidate = inPool.acquire()
                        nextLen = readFully(input, candidate)
                        if (nextLen == 0) inPool.release(candidate) else next = candidate
                    }
                    val last = next == null

                    val source = current
                    val length = currentLen
                    val nonce = nonce(noncePrefix, index)
                    val aad = if (last) aadLast else aadMid
                    val target = outPool.acquire()
                    pipeline.submit(Callable { encryptBlock(keySpec, nonce, aad, source, length, target) }, sink)

                    if (next == null) break
                    current = next
                    currentLen = nextLen
                    index++
                }
                pipeline.drain(sink)
                output.flush()
            } catch (t: Throwable) {
                pipeline.cancelAll()
                throw t
            }
        } finally {
            fileKey.fill(0)
        }
    }

    /**
     * @param onProgress получает число уже обработанных байт зашифрованного файла (с заголовком).
     */
    fun decrypt(
        input: InputStream,
        output: OutputStream,
        executor: Executor = DIRECT_EXECUTOR,
        maxInFlight: Int = 1,
        isCancelled: () -> Boolean = { false },
        onProgress: (Long) -> Unit = {},
    ) {
        require(maxInFlight >= 1)
        val header = Header.read(input)
        val master = masterKeyFor(header.kdf, header.kdfSalt)
        val fileKey = fileKey(header, master)
        try {
            val keySpec = SecretKeySpec(fileKey, "AES")
            val aadMid = header.raw + byteArrayOf(0)
            val aadLast = header.raw + byteArrayOf(1)
            val encSize = header.chunkSize + TAG_SIZE
            val inPool = BufferPool(encSize)
            val outPool = BufferPool(encSize)
            val pipeline = OrderedPipeline(executor, maxInFlight)

            var consumed = header.size.toLong()
            val sink: (Block) -> Unit = { block ->
                output.write(block.data, 0, block.dataLen)
                consumed += block.srcLen
                outPool.release(block.data)
                inPool.release(block.inBuf)
                onProgress(consumed)
            }

            try {
                var current = inPool.acquire()
                var currentLen = readFully(input, current)
                var index = 0L
                while (true) {
                    if (isCancelled()) throw CancellationException("Отменено")
                    var next: ByteArray? = null
                    var nextLen = 0
                    if (currentLen == encSize) {
                        val candidate = inPool.acquire()
                        nextLen = readFully(input, candidate)
                        if (nextLen == 0) inPool.release(candidate) else next = candidate
                    }
                    val last = next == null

                    val source = current
                    val length = currentLen
                    val blockIndex = index
                    val nonce = nonce(header.noncePrefix, index)
                    val aad = if (last) aadLast else aadMid
                    val target = outPool.acquire()
                    pipeline.submit(
                        Callable { decryptBlock(keySpec, nonce, aad, blockIndex, source, length, target) },
                        sink,
                    )

                    if (next == null) break
                    current = next
                    currentLen = nextLen
                    index++
                }
                pipeline.drain(sink)
                output.flush()
            } catch (t: Throwable) {
                pipeline.cancelAll()
                throw t
            }
        } finally {
            fileKey.fill(0)
        }
    }

    override fun close() {
        synchronized(lock) {
            closed = true
            password.fill('\u0000')
            for (key in masterKeys.values) key.fill(0)
            masterKeys.clear()
            encryptMaster?.fill(0)
            encryptMaster = null
            encryptSalt = null
        }
    }

    /** Один мастер-ключ на сессию для шифрования: Argon2 считается при первом файле. */
    private fun encryptionMasterKey(): Pair<ByteArray, ByteArray> = synchronized(lock) {
        check(!closed) { "Сессия закрыта" }
        var salt = encryptSalt
        var key = encryptMaster
        if (salt == null || key == null) {
            salt = ByteArray(Header.SALT_SIZE).also(random::nextBytes)
            key = deriver.derive(password, salt, kdfParams)
            encryptSalt = salt
            encryptMaster = key
        }
        Pair(salt, key)
    }

    /**
     * Мастер-ключ для расшифровки, с кэшем по (параметры, соль): файлы одной пачки
     * имеют одну соль Argon2, поэтому на папку из тысяч файлов Argon2 считается один раз.
     * Расчёты идут строго по одному, чтобы не умножать расход памяти.
     */
    private fun masterKeyFor(params: KdfParams, salt: ByteArray): ByteArray = synchronized(lock) {
        check(!closed) { "Сессия закрыта" }
        val id = "${params.memoryKiB}/${params.iterations}/${params.parallelism}/" + String(salt, Charsets.ISO_8859_1)
        masterKeys.getOrPut(id) { deriver.derive(password, salt, params) }
    }

    /** Новый массив: его стирают после использования, а мастер-ключ остаётся в кэше. */
    private fun fileKey(header: Header, master: ByteArray): ByteArray {
        val fileSalt = header.fileSalt ?: return master.copyOf() // версия 1: ключ = результат Argon2
        return Hkdf.derive(master, fileSalt, FILE_KEY_INFO, KEY_SIZE)
    }

    private companion object {
        const val TAG_SIZE = 16
        const val KEY_SIZE = 32
    }
}

private fun encryptBlock(
    key: SecretKeySpec,
    nonce: ByteArray,
    aad: ByteArray,
    input: ByteArray,
    length: Int,
    out: ByteArray,
): Block {
    val cipher = CIPHER.get()!!
    cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(16 * 8, nonce))
    cipher.updateAAD(aad)
    val n = cipher.doFinal(input, 0, length, out, 0)
    return Block(out, n, input, length)
}

private fun decryptBlock(
    key: SecretKeySpec,
    nonce: ByteArray,
    aad: ByteArray,
    index: Long,
    input: ByteArray,
    length: Int,
    out: ByteArray,
): Block {
    if (length < 16) throw CorruptedFileException()
    val cipher = CIPHER.get()!!
    cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(16 * 8, nonce))
    cipher.updateAAD(aad)
    val n = try {
        cipher.doFinal(input, 0, length, out, 0)
    } catch (e: BadPaddingException) { // в том числе AEADBadTagException
        throw if (index == 0L) WrongPasswordOrCorruptedException() else CorruptedFileException()
    }
    return Block(out, n, input, length)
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
internal fun readFully(input: InputStream, buffer: ByteArray, offset: Int = 0, length: Int = buffer.size - offset): Int {
    var done = 0
    while (done < length) {
        val n = input.read(buffer, offset + done, length - done)
        if (n < 0) break
        done += n
    }
    return done
}

/**
 * Удобная обёртка для одного файла: создаёт сессию на один вызов.
 * Для нескольких файлов используйте [FileCryptoSession], чтобы Argon2 считался один раз.
 */
object FileCrypto {
    const val EXTENSION = "flk"

    const val DEFAULT_CHUNK_SIZE = 1 shl 20 // 1 МиБ
    const val MIN_CHUNK_SIZE = 4 * 1024
    const val MAX_CHUNK_SIZE = 16 * 1024 * 1024

    /**
     * Прогрев JIT для JVM на настольных системах. Пока HotSpot не скомпилировал горячий код,
     * AES-GCM работает на интерпретаторе (~85 МиБ/с вместо нескольких ГиБ/с), а это около 6 секунд
     * от начала работы. Вызывайте при запуске программы в фоновом потоке: пока пользователь выбирает
     * файлы и вводит пароль, шифрование успевает разогнаться. На Android не нужен (там нативный код).
     * Безопасно вызывать многократно; ключи и данные одноразовые, ничего не сохраняется.
     */
    fun warmUp(maxMillis: Long = 15_000) {
        val started = System.nanoTime()
        val zeroKey = KeyDeriver { _, _, _ -> ByteArray(32) }
        val params = KdfParams(1024, 1, 1)
        val sample = ByteArray(8 shl 20) { (it * 31).toByte() }
        val sink = object : OutputStream() {
            override fun write(b: Int) {}
            override fun write(b: ByteArray, off: Int, len: Int) {}
        }
        val packed = java.io.ByteArrayOutputStream(sample.size + 4096)
        var fastRounds = 0
        FileCryptoSession(CharArray(1), params, zeroKey).use { session ->
            while (fastRounds < 3 && (System.nanoTime() - started) / 1_000_000 < maxMillis) {
                val t = System.nanoTime()
                packed.reset()
                session.encrypt(java.io.ByteArrayInputStream(sample), packed)
                session.decrypt(java.io.ByteArrayInputStream(packed.toByteArray()), sink)
                val seconds = (System.nanoTime() - t) / 1e9
                // 16 МиБ за раунд (шифрование + расшифровка); быстрее ~1 ГиБ/с считаем прогретым
                fastRounds = if (16.0 / seconds > 1000) fastRounds + 1 else 0
            }
        }
    }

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
        FileCryptoSession(password, kdfParams, deriver, random).use {
            it.encrypt(input, output, chunkSize, isCancelled = isCancelled, onProgress = onProgress)
        }
    }

    fun decrypt(
        input: InputStream,
        output: OutputStream,
        password: CharArray,
        deriver: KeyDeriver = Argon2idDeriver,
        isCancelled: () -> Boolean = { false },
        onProgress: (Long) -> Unit = {},
    ) {
        FileCryptoSession(password, deriver = deriver).use {
            it.decrypt(input, output, isCancelled = isCancelled, onProgress = onProgress)
        }
    }
}
