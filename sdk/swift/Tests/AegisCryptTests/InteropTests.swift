import CAegisCrypt
import Foundation
import XCTest
@testable import AegisCrypt

final class InteropTests: XCTestCase {
    func testSharedVectorAndAuthenticationFailure() throws {
        guard let library = ProcessInfo.processInfo.environment["AEGISCRYPT_LIBRARY"] else {
            throw XCTSkip("Set AEGISCRYPT_LIBRARY to the locally built native library")
        }
        _ = library
        let repository = ProcessInfo.processInfo.environment["AEGISCRYPT_REPOSITORY"] ?? "."
        let vectors: [(String, Data)] = [
            ("aegis-file-v1-password-empty.hex", Data()),
            ("aegis-file-v1-password-one-byte.hex", Data([0x41]))
        ]
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("aegis-swift-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        let input = directory.appendingPathComponent("fixture.agc")
        let output = directory.appendingPathComponent("plain.bin")
        let aegis = try Aegis()
        defer { try? FileManager.default.removeItem(at: directory) }

        for (name, expected) in vectors {
            let vector = URL(fileURLWithPath: repository)
                .appendingPathComponent("tests/vectors/\(name)")
            let encoded = Data(hex: try String(contentsOf: vector, encoding: .ascii)
                .trimmingCharacters(in: .whitespacesAndNewlines))
            try encoded.write(to: input)
            try aegis.decryptFile(at: input, to: output, password: Data("vector password".utf8))
            XCTAssertEqual(try Data(contentsOf: output), expected)
            try FileManager.default.removeItem(at: output)
        }

        let emptyVector = URL(fileURLWithPath: repository)
            .appendingPathComponent("tests/vectors/\(vectors[0].0)")
        var tampered = Data(hex: try String(contentsOf: emptyVector, encoding: .ascii)
            .trimmingCharacters(in: .whitespacesAndNewlines))
        tampered[tampered.index(before: tampered.endIndex)] ^= 1
        try tampered.write(to: input)
        XCTAssertThrowsError(try aegis.decryptFile(
            at: input, to: output, password: Data("vector password".utf8)
        )) { error in
            XCTAssertEqual((error as? AegisError)?.status, .authenticationFailure)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
    }
}

private extension Data {
    init(hex: String) {
        self.init(stride(from: 0, to: hex.count, by: 2).compactMap { index in
            let start = hex.index(hex.startIndex, offsetBy: index)
            let end = hex.index(start, offsetBy: 2)
            return UInt8(hex[start..<end], radix: 16)
        })
    }
}
