import CryptoExtras
import Foundation
import Testing

@testable import Tamga

@Suite("Rsa")
struct RsaTests {
    @Test("verifyPkcs1 returns true for a valid PKCS#1 v1.5 signature")
    func verifyPkcs1ReturnsTrueForValidSignature() {
        let pair = RsaTestKey.generate()
        let message = Data("machine file payload".utf8)
        let signature = RsaTestKey.sign(message, with: pair.privateKey, padding: .insecurePKCS1v1_5)

        #expect(Rsa.verifyPkcs1(publicKeyDER: pair.publicKeySPKI, message: message, signature: signature))
    }

    @Test("verifyPss returns true for a valid PSS signature")
    func verifyPssReturnsTrueForValidSignature() {
        let pair = RsaTestKey.generate()
        let message = Data("machine file payload".utf8)
        let signature = RsaTestKey.sign(message, with: pair.privateKey, padding: .PSS)

        #expect(Rsa.verifyPss(publicKeyDER: pair.publicKeySPKI, message: message, signature: signature))
    }

    @Test("verifyPkcs1 returns false for a tampered message")
    func verifyPkcs1ReturnsFalseForTamperedMessage() {
        let pair = RsaTestKey.generate()
        let original = Data("original".utf8)
        let signature = RsaTestKey.sign(original, with: pair.privateKey, padding: .insecurePKCS1v1_5)

        let tampered = Data("tampered".utf8)
        #expect(!Rsa.verifyPkcs1(publicKeyDER: pair.publicKeySPKI, message: tampered, signature: signature))
    }

    @Test("verifyPkcs1 does not accept a PSS signature (padding schemes are not interchangeable)")
    func verifyPkcs1RejectsPssSignature() {
        let pair = RsaTestKey.generate()
        let message = Data("machine file payload".utf8)
        let pssSignature = RsaTestKey.sign(message, with: pair.privateKey, padding: .PSS)

        #expect(!Rsa.verifyPkcs1(publicKeyDER: pair.publicKeySPKI, message: message, signature: pssSignature))
    }

    @Test("verifyPkcs1 returns false for a mismatched key")
    func verifyPkcs1ReturnsFalseForMismatchedKey() {
        let signingPair = RsaTestKey.generate()
        let otherPair = RsaTestKey.generate()
        let message = Data("machine file payload".utf8)
        let padding = _RSA.Signing.Padding.insecurePKCS1v1_5
        let signature = RsaTestKey.sign(message, with: signingPair.privateKey, padding: padding)

        #expect(!Rsa.verifyPkcs1(publicKeyDER: otherPair.publicKeySPKI, message: message, signature: signature))
    }

    @Test("verifyPkcs1 returns false, not a crash, for a malformed public key")
    func verifyPkcs1ReturnsFalseForMalformedKey() {
        let malformed = Data([0x01, 0x02, 0x03])
        let message = Data("payload".utf8)
        let signature = Data(repeating: 0, count: 256)
        #expect(!Rsa.verifyPkcs1(publicKeyDER: malformed, message: message, signature: signature))
    }

    /// The 3.x heap corruption (GHSA-8q93-f6xh-4f6f) only showed after many
    /// parse failures: 2000 sequential malformed parses aborted the process with
    /// `nanov2_guard_corruption_detected`, while one parse did not. A single
    /// malformed key proves nothing about it, so this repeats the failure.
    @Test("2000 sequential malformed public keys neither crash nor verify")
    func repeatedMalformedKeysDoNotCorruptTheHeap() {
        let message = Data("payload".utf8)
        let signature = Data(repeating: 0, count: 256)
        let malformedKeys = [
            Data([0x01, 0x02, 0x03]),
            Data([0x30, 0x03, 0x02, 0x01, 0x00]),
            Data([0x30, 0x82, 0xFF, 0xFF, 0x02, 0x01, 0x00]),
            Data(repeating: 0x30, count: 64)
        ]
        var accepted = 0
        for index in 0..<2000 where Rsa.verifyPkcs1(
            publicKeyDER: malformedKeys[index % malformedKeys.count], message: message, signature: signature) {
            accepted += 1
        }
        #expect(accepted == 0)
    }

    /// `Rsa.importPublicKey` enforces 2048 bits through the dependency's
    /// `keySizeInBits`. swift-crypto before 4.5.2 derived that figure from the
    /// modulus byte length, so a 2041-bit modulus padded into 256 bytes could
    /// report 2048 and pass the guard. This pins the dependency floor that makes
    /// the guard truthful.
    @Test("a 2041-bit modulus is never reported as a 2048-bit key")
    func shortModulusDoesNotReportAs2048Bits() {
        var modulus = [UInt8](repeating: 0xAB, count: 256)
        modulus[0] = 0x01
        modulus[255] |= 0x01
        let der = Self.pkcs1PublicKeyDER(modulus: modulus, exponent: [0x01, 0x00, 0x01])

        let key = try? _RSA.Signing.PublicKey(derRepresentation: der)

        #expect(key == nil || key?.keySizeInBits != Rsa.requiredKeySizeInBits)
    }

    private static func pkcs1PublicKeyDER(modulus: [UInt8], exponent: [UInt8]) -> Data {
        func length(_ count: Int) -> [UInt8] {
            count < 0x80 ? [UInt8(count)] : [0x82, UInt8(count >> 8), UInt8(count & 0xFF)]
        }
        func integer(_ bytes: [UInt8]) -> [UInt8] {
            let body = (bytes.first.map { $0 & 0x80 != 0 } ?? false) ? [0x00] + bytes : bytes
            return [0x02] + length(body.count) + body
        }
        let body = integer(modulus) + integer(exponent)
        return Data([0x30] + length(body.count) + body)
    }
}
