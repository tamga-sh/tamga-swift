import Testing

@testable import Tamga

/// `OfflineFileAlgorithm.parse` on its own.
///
/// `alg` is not covered by the signature, so on a file that otherwise verifies
/// every byte of it is attacker-chosen. Only the two exact strings pass.
@Suite("OfflineFileAlgorithm")
struct OfflineFileAlgorithmTests {
    @Test("parses the two alg strings the server emits")
    func parsesTheTwoServerStrings() throws {
        #expect(try OfflineFileAlgorithm.parse("base64+ml-dsa-87", kind: "license") == .plain)
        #expect(try OfflineFileAlgorithm.parse("aes-256-gcm+ml-dsa-87", kind: "machine") == .encrypted)
        #expect(!OfflineFileAlgorithm.plain.isEncrypted)
        #expect(OfflineFileAlgorithm.encrypted.isEncrypted)
    }

    @Test(
        "rejects every removed algorithm and every near-miss",
        arguments: [
            "base64+ed25519+v2", "aes-256-gcm+ed25519+v2", "base64+ecdsa-p256+v2", "base64+ecdsa-p384+v2",
            "aes-256-gcm+ecdsa-p384+v2", "base64+rsa-sha256+v2", "base64+rsa-pss-sha256+v2",
            "base64+ml-dsa-87+v2", "base64+ml-dsa-65", "base64+ml-dsa-870", "BASE64+ML-DSA-87",
            " base64+ml-dsa-87", "base64+ml-dsa-87 ", "base64+ml-dsa-87\n", "xbase64+ml-dsa-87",
            "aes-256-gcm-x+ml-dsa-87", "aes-256-gcm", "base64", "ml-dsa-87", "+ml-dsa-87", "", "+"
        ]
    )
    func rejectsNearMisses(alg: String) {
        do {
            _ = try OfflineFileAlgorithm.parse(alg, kind: "machine")
            Issue.record("'\(alg)' must be refused")
        } catch TamgaCheckoutError.unsupportedAlgorithm(let message) {
            #expect(message.contains("machine file"))
            #expect(message.contains("'\(alg)'"))
        } catch {
            Issue.record("unexpected error \(error)")
        }
    }
}
