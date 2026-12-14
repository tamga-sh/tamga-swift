import Foundation
import Testing

@testable import Tamga

/// The two primitives the sealed offline state needs beyond what the file formats use:
/// the state-key derivation and AES-256-GCM with additional authenticated data. Expected
/// values come from Python `cryptography`, not from this SDK.
@Suite("Offline state crypto")
struct OfflineCryptoTests {
    private static let key = Data(hexString: "d2494c17898f0eb0f59276f8040d2f6468b96bc3f73c99a3235d156465c1263a")
    private static let aad = Data("tamga-offline-state/v1".utf8)

    @Test("the state key is HKDF-SHA256 over account, product and fingerprint, NUL-separated")
    func stateKeyKnownAnswer() {
        let derived = Hkdf.deriveOfflineStateKey(
            licenseKey: "TAMGA-VECTOR-KEY-0001",
            accountId: "01936f3e-0000-7000-8000-00000000a001",
            productId: "01936f3e-0000-7000-8000-00000000d001",
            fingerprint: String(repeating: "f", count: 64))
        #expect(derived == Self.key)
    }

    @Test("every input of the state key matters")
    func stateKeyBindsEveryInput() {
        func derive(_ key: String, _ account: String, _ product: String, _ fingerprint: String) -> Data {
            Hkdf.deriveOfflineStateKey(
                licenseKey: key, accountId: account, productId: product, fingerprint: fingerprint)
        }
        let reference = derive("K", "a", "p", "f")
        let variants = [
            derive("L", "a", "p", "f"), derive("K", "b", "p", "f"), derive("K", "a", "q", "f"),
            derive("K", "a", "p", "g"),
            // The separator is part of the input: moving a byte across it changes the key.
            derive("K", "ap", "", "f")
        ]
        #expect(Set(variants + [reference]).count == variants.count + 1)
        #expect(reference.count == 32)
    }

    @Test("AES-GCM with AAD matches the independent known answer")
    func sealWithAadKnownAnswer() throws {
        let nonce = Data((0..<12).map(UInt8.init))
        let sealed = try AesGcmCipher.seal(
            key: Self.key, nonce: nonce, plaintext: Data("hello offline state".utf8), authenticating: Self.aad)
        #expect(sealed.ciphertext + sealed.tag == Data(
            hexString: "4667eaf05540854f0a75a607907f8c6899b0ff36f8d36d0644d020e161cf3cb25232c2"))
    }

    @Test("a different AAD, or none, does not open the box")
    func aadIsAuthenticated() throws {
        let nonce = Data((0..<12).map(UInt8.init))
        let sealed = try AesGcmCipher.seal(
            key: Self.key, nonce: nonce, plaintext: Data("x".utf8), authenticating: Self.aad)
        let opened = try AesGcmCipher.open(
            key: Self.key, nonce: nonce, ciphertext: sealed.ciphertext, tag: sealed.tag, authenticating: Self.aad)
        #expect(opened == Data("x".utf8))
        #expect(throws: AesGcmCipher.CipherError.authenticationFailed) {
            try AesGcmCipher.open(key: Self.key, nonce: nonce, ciphertext: sealed.ciphertext, tag: sealed.tag)
        }
        #expect(throws: AesGcmCipher.CipherError.authenticationFailed) {
            try AesGcmCipher.open(
                key: Self.key, nonce: nonce, ciphertext: sealed.ciphertext, tag: sealed.tag,
                authenticating: Data("other".utf8))
        }
    }
}

extension Data {
    /// Test-only hex reader; the input is a literal in the test.
    init(hexString: String) {
        var bytes: [UInt8] = []
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2)
            bytes.append(UInt8(hexString[index..<next], radix: 16) ?? 0)
            index = next
        }
        self.init(bytes)
    }
}
