package org.aegiscrypt

import com.sun.jna.Library
import com.sun.jna.Native
import java.nio.file.Path

enum class Status(val code: Int) {
    SUCCESS(0), INVALID_ARGUMENT(1), IO_FAILURE(2), OUTPUT_EXISTS(3),
    AUTHENTICATION_FAILURE(4), RESOURCE_LIMIT(5), UNSUPPORTED_PROFILE(6),
    CRYPTO_FAILURE(7), PUBLICATION_DURABILITY_FAILURE(8), INTERNAL_FAILURE(255)
}

class AegisException(val status: Status) :
    IllegalStateException("AegisCrypt operation failed (${status.name})")

internal interface AegisNative : Library {
    fun aegis_api_version(): Int
    fun aegis_encrypt_file_password(
        input: ByteArray, inputLength: Long, output: ByteArray, outputLength: Long,
        password: ByteArray, passwordLength: Long, chunkSize: Int
    ): Int
    fun aegis_decrypt_file_password(
        input: ByteArray, inputLength: Long, output: ByteArray, outputLength: Long,
        password: ByteArray, passwordLength: Long
    ): Int
    fun aegis_encrypt_file_recipient(
        input: ByteArray, inputLength: Long, output: ByteArray, outputLength: Long,
        recipientId: ByteArray, mlkemPublicKey: ByteArray, x25519PublicKey: ByteArray,
        chunkSize: Int
    ): Int
    fun aegis_decrypt_file_recipient(
        input: ByteArray, inputLength: Long, output: ByteArray, outputLength: Long,
        recipientId: ByteArray, mlkemPrivateKey: ByteArray, x25519PrivateKey: ByteArray
    ): Int
}

/** Thin Kotlin/JVM wrapper over the fixed-version native C ABI. */
class Aegis(libraryPath: String? = System.getenv("AEGISCRYPT_LIBRARY")) {
    private val native: AegisNative

    init {
        require(!libraryPath.isNullOrBlank()) {
            "Pass the native library path or set AEGISCRYPT_LIBRARY"
        }
        native = Native.load(libraryPath, AegisNative::class.java)
        check(native.aegis_api_version().ushr(16) == 1) {
            "Unsupported AegisCrypt ABI major version"
        }
    }

    fun encryptFile(input: Path, output: Path, password: ByteArray, chunkSize: Int = 0) {
        require(password.size in 1..1024)
        val source = pathBytes(input)
        val destination = pathBytes(output)
        val passwordCopy = password.copyOf()
        try {
            checkStatus(native.aegis_encrypt_file_password(
                source, source.size.toLong(), destination, destination.size.toLong(),
                passwordCopy, passwordCopy.size.toLong(), chunkSize
            ))
        } finally {
            passwordCopy.fill(0)
        }
    }

    fun decryptFile(input: Path, output: Path, password: ByteArray) {
        require(password.size in 1..1024)
        val source = pathBytes(input)
        val destination = pathBytes(output)
        val passwordCopy = password.copyOf()
        try {
            checkStatus(native.aegis_decrypt_file_password(
                source, source.size.toLong(), destination, destination.size.toLong(),
                passwordCopy, passwordCopy.size.toLong()
            ))
        } finally {
            passwordCopy.fill(0)
        }
    }

    fun encryptFileForRecipient(
        input: Path, output: Path, recipientId: ByteArray, mlkemPublicKey: ByteArray,
        x25519PublicKey: ByteArray, chunkSize: Int = 0
    ) {
        validateRecipient(recipientId, mlkemPublicKey, x25519PublicKey, 1184)
        val source = pathBytes(input)
        val destination = pathBytes(output)
        checkStatus(native.aegis_encrypt_file_recipient(
            source, source.size.toLong(), destination, destination.size.toLong(),
            recipientId, mlkemPublicKey, x25519PublicKey, chunkSize
        ))
    }

    fun decryptFileForRecipient(
        input: Path, output: Path, recipientId: ByteArray, mlkemPrivateKey: ByteArray,
        x25519PrivateKey: ByteArray
    ) {
        validateRecipient(recipientId, mlkemPrivateKey, x25519PrivateKey, 2400)
        val source = pathBytes(input)
        val destination = pathBytes(output)
        val mlkemCopy = mlkemPrivateKey.copyOf()
        val x25519Copy = x25519PrivateKey.copyOf()
        try {
            checkStatus(native.aegis_decrypt_file_recipient(
                source, source.size.toLong(), destination, destination.size.toLong(),
                recipientId, mlkemCopy, x25519Copy
            ))
        } finally {
            mlkemCopy.fill(0)
            x25519Copy.fill(0)
        }
    }

    private fun pathBytes(path: Path): ByteArray {
        val bytes = path.toString().toByteArray(Charsets.UTF_8)
        require(bytes.isNotEmpty() && bytes.size <= 32768 && !bytes.contains(0))
        return bytes
    }

    private fun validateRecipient(id: ByteArray, kem: ByteArray, x: ByteArray, kemLength: Int) {
        require(id.size == 16 && kem.size == kemLength && x.size == 32)
    }

    private fun checkStatus(code: Int) {
        if (code == 0) return
        throw AegisException(Status.entries.firstOrNull { it.code == code } ?: Status.INTERNAL_FAILURE)
    }
}
