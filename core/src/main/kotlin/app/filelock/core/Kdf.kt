package app.filelock.core

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.text.Normalizer

/**
 * Параметры Argon2id. Хранятся в заголовке файла, поэтому их можно повышать
 * в будущих версиях, не ломая расшифровку старых файлов.
 */
data class KdfParams(
    val memoryKiB: Int,
    val iterations: Int,
    val parallelism: Int,
) {
    /** Проверка границ: защита и от ошибок, и от специально подделанного заголовка (DoS по памяти). */
    fun isValid(): Boolean =
        parallelism in 1..MAX_PARALLELISM &&
            iterations in 1..MAX_ITERATIONS &&
            memoryKiB in (8 * parallelism)..MAX_MEMORY_KIB

    companion object {
        /** RFC 9106, вариант для ограниченной памяти: 64 МиБ, 3 прохода, 4 потока. */
        val DEFAULT = KdfParams(memoryKiB = 64 * 1024, iterations = 3, parallelism = 4)

        const val MAX_MEMORY_KIB = 1024 * 1024 // 1 ГиБ
        const val MAX_ITERATIONS = 20
        const val MAX_PARALLELISM = 16
    }
}

/** Превращает пароль в 256-битный ключ. Интерфейс нужен, чтобы можно было подменить KDF в тестах. */
fun interface KeyDeriver {
    fun derive(password: CharArray, salt: ByteArray, params: KdfParams): ByteArray
}

object Argon2idDeriver : KeyDeriver {
    const val KEY_SIZE = 32

    override fun derive(password: CharArray, salt: ByteArray, params: KdfParams): ByteArray {
        // NFKC: один и тот же пароль, набранный на разных платформах/клавиатурах,
        // даёт одинаковые байты (например, «é» одним символом или с комбинируемым акцентом).
        val normalized = Normalizer.normalize(String(password), Normalizer.Form.NFKC)
        val passwordBytes = normalized.toByteArray(Charsets.UTF_8)
        try {
            val argon = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withIterations(params.iterations)
                .withMemoryAsKB(params.memoryKiB)
                .withParallelism(params.parallelism)
                .withSalt(salt)
                .build()
            val generator = Argon2BytesGenerator()
            generator.init(argon)
            val key = ByteArray(KEY_SIZE)
            generator.generateBytes(passwordBytes, key)
            return key
        } finally {
            passwordBytes.fill(0)
        }
    }
}
