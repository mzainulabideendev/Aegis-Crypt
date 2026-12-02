import CAegisCrypt
import Foundation

public enum AegisStatus: Int32, Error {
    case success = 0
    case invalidArgument = 1
    case ioFailure = 2
    case outputExists = 3
    case authenticationFailure = 4
    case resourceLimit = 5
    case unsupportedProfile = 6
    case cryptoFailure = 7
    case publicationDurabilityFailure = 8
    case internalFailure = 255
}

public struct AegisError: Error {
    public let status: AegisStatus
}

public struct Aegis {
    public init() throws {
        guard aegis_api_version() >> 16 == 1 else {
            throw AegisError(status: .unsupportedProfile)
        }
    }

    public func encryptFile(
        at input: URL, to output: URL, password: Data, chunkSize: UInt32 = 0
    ) throws {
        try validatePassword(password)
        try withPaths(input, output) { inPtr, inLen, outPtr, outLen in
            password.withUnsafeBytes { passRaw in
                aegis_encrypt_file_password(
                    inPtr, inLen, outPtr, outLen,
                    passRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), password.count, chunkSize
                )
            }
        }
    }

    public func decryptFile(at input: URL, to output: URL, password: Data) throws {
        try validatePassword(password)
        try withPaths(input, output) { inPtr, inLen, outPtr, outLen in
            password.withUnsafeBytes { passRaw in
                aegis_decrypt_file_password(
                    inPtr, inLen, outPtr, outLen,
                    passRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), password.count
                )
            }
        }
    }

    public func encryptFileForRecipient(
        at input: URL, to output: URL, recipientId: Data,
        mlkemPublicKey: Data, x25519PublicKey: Data, chunkSize: UInt32 = 0
    ) throws {
        try validateRecipient(recipientId, mlkemPublicKey, x25519PublicKey, mlkemLength: 1184)
        try withPaths(input, output) { inPtr, inLen, outPtr, outLen in
            recipientId.withUnsafeBytes { idRaw in
                mlkemPublicKey.withUnsafeBytes { kemRaw in
                    x25519PublicKey.withUnsafeBytes { xRaw in
                        aegis_encrypt_file_recipient(
                            inPtr, inLen, outPtr, outLen,
                            idRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            kemRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            xRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), chunkSize
                        )
                    }
                }
            }
        }
    }

    public func decryptFileForRecipient(
        at input: URL, to output: URL, recipientId: Data,
        mlkemPrivateKey: Data, x25519PrivateKey: Data
    ) throws {
        try validateRecipient(recipientId, mlkemPrivateKey, x25519PrivateKey, mlkemLength: 2400)
        try withPaths(input, output) { inPtr, inLen, outPtr, outLen in
            recipientId.withUnsafeBytes { idRaw in
                mlkemPrivateKey.withUnsafeBytes { kemRaw in
                    x25519PrivateKey.withUnsafeBytes { xRaw in
                        aegis_decrypt_file_recipient(
                            inPtr, inLen, outPtr, outLen,
                            idRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            kemRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            xRaw.baseAddress?.assumingMemoryBound(to: UInt8.self)
                        )
                    }
                }
            }
        }
    }

    private func withPaths(
        _ input: URL, _ output: URL,
        _ operation: (UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int) -> Int32
    ) throws {
        let inputBytes = Array(input.path.utf8)
        let outputBytes = Array(output.path.utf8)
        guard !inputBytes.isEmpty, !outputBytes.isEmpty,
              inputBytes.count <= 32768, outputBytes.count <= 32768,
              !inputBytes.contains(0), !outputBytes.contains(0) else {
            throw AegisError(status: .invalidArgument)
        }
        let result = inputBytes.withUnsafeBufferPointer { inBuffer in
            outputBytes.withUnsafeBufferPointer { outBuffer in
                operation(inBuffer.baseAddress, inBuffer.count, outBuffer.baseAddress, outBuffer.count)
            }
        }
        try check(result)
    }

    private func validatePassword(_ password: Data) throws {
        guard (1...1024).contains(password.count) else {
            throw AegisError(status: .invalidArgument)
        }
    }

    private func validateRecipient(_ id: Data, _ kem: Data, _ x: Data, mlkemLength: Int) throws {
        guard id.count == 16, kem.count == mlkemLength, x.count == 32 else {
            throw AegisError(status: .invalidArgument)
        }
    }

    private func check(_ code: Int32) throws {
        guard code == 0 else {
            throw AegisError(status: AegisStatus(rawValue: code) ?? .internalFailure)
        }
    }
}
