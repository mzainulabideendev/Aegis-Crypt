package org.aegiscrypt

import java.nio.file.Files
import java.nio.file.Path
import java.util.HexFormat
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertEquals

class InteropTest {
    @Test
    fun decryptsSharedVectorAndRejectsTampering() {
        val library = System.getenv("AEGISCRYPT_LIBRARY")
            ?: error("Set AEGISCRYPT_LIBRARY to the locally built native library")
        val repository = Path.of(System.getenv("AEGISCRYPT_REPOSITORY") ?: ".")
        val vectorNames = listOf(
            "aegis-file-v1-password-empty.hex" to byteArrayOf(),
            "aegis-file-v1-password-one-byte.hex" to byteArrayOf(0x41),
        )
        val directory = Files.createTempDirectory("aegis-kotlin-")
        val input = directory.resolve("fixture.agc")
        val output = directory.resolve("plain.bin")
        val aegis = Aegis(library)
        try {
            for ((name, expected) in vectorNames) {
                val encoded = HexFormat.of().parseHex(
                    Files.readString(repository.resolve("tests/vectors").resolve(name)).trim()
                )
                Files.write(input, encoded)
                aegis.decryptFile(input, output, "vector password".toByteArray())
                assertContentEquals(expected, Files.readAllBytes(output))
                Files.delete(output)
            }

            val encoded = HexFormat.of().parseHex(
                Files.readString(repository.resolve("tests/vectors").resolve(vectorNames.first().first)).trim()
            )
            encoded[encoded.lastIndex] = (encoded.last().toInt() xor 1).toByte()
            Files.write(input, encoded)
            val error = assertFailsWith<AegisException> {
                aegis.decryptFile(input, output, "vector password".toByteArray())
            }
            assertEquals(Status.AUTHENTICATION_FAILURE, error.status)
            assertFalse(Files.exists(output))
        } finally {
            Files.deleteIfExists(output)
            Files.deleteIfExists(input)
            Files.deleteIfExists(directory)
        }
    }
}
