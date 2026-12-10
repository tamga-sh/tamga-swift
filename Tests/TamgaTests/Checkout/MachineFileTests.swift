import Foundation
import Testing

@testable import Tamga

@Suite("MachineFile")
struct MachineFileTests {
    private func plainFile(key: TestMlDsaKey) -> String {
        let enc = CheckoutFixture.plainEnc(json: CheckoutFixture.machinePayloadJSON())
        let sig = CheckoutFixture.machineSign(enc: enc, privateKey: key)
        return CheckoutFixture.wrapMachinePEM(enc: enc, sig: sig, alg: "base64+ml-dsa-87")
    }

    @Test("verify succeeds for a valid ML-DSA-87-signed file")
    func verifySucceedsForMlDsa87() throws {
        let key = TestMlDsaKey()
        let file = try MachineFile.parse(plainFile(key: key))
        #expect(try file.verify(scheme: .mlDsa87Sign, publicKey: key.spki))
    }

    @Test("verify treats .none scheme the same as ML_DSA_87_SIGN (server default)")
    func verifyNoneSchemeDefaultsToMlDsa87() throws {
        let key = TestMlDsaKey()
        let file = try MachineFile.parse(plainFile(key: key))
        #expect(try file.verify(scheme: .none, publicKey: key.spki))
    }

    @Test("verify throws schemeNotSupported for a removed scheme, before any signature check",
          arguments: ["ED25519_SIGN", "ECDSA_P384_SIGN", "RSA_2048_JWT_RS256"])
    func verifyThrowsForRemovedScheme(wire: String) throws {
        let key = TestMlDsaKey()
        let file = try MachineFile.parse(plainFile(key: key))
        do {
            _ = try file.verify(scheme: LicenseScheme(wireValue: wire), publicKey: key.spki)
            Issue.record("a \(wire) licence must be refused")
        } catch TamgaCheckoutError.schemeNotSupported(let message) {
            #expect(message.contains(wire))
        }
    }

    @Test("a machine file signed with the licence-file context does not verify")
    func licenceContextSignatureIsRefused() throws {
        let key = TestMlDsaKey()
        let enc = CheckoutFixture.plainEnc(json: CheckoutFixture.machinePayloadJSON())
        let sig = CheckoutFixture.licenseSign(enc: enc, privateKey: key)
        let file = try MachineFile.parse(
            CheckoutFixture.wrapMachinePEM(enc: enc, sig: sig, alg: "base64+ml-dsa-87"))
        #expect(try file.verify(scheme: .mlDsa87Sign, publicKey: key.spki) == false)
    }

    @Test("verifyAndDecrypt returns the embedded Machine for a valid plain (unencrypted) file")
    func verifyAndDecryptReturnsMachineForPlainFile() throws {
        let signingKey = TestMlDsaKey()
        let fingerprint = "plain-fingerprint-xyz"
        let json = CheckoutFixture.machinePayloadJSON(fingerprint: fingerprint)
        let enc = CheckoutFixture.plainEnc(json: json)
        let sig = CheckoutFixture.machineSign(enc: enc, privateKey: signingKey)
        let pem = CheckoutFixture.wrapMachinePEM(enc: enc, sig: sig, alg: "base64+ml-dsa-87")

        let file = try MachineFile.parse(pem)
        let machine = try file.verifyAndDecrypt(
            scheme: .mlDsa87Sign, publicKey: signingKey.spki,
            licenseKey: "unused-for-plain", fingerprint: fingerprint
        )

        #expect(machine.id == "mach_123")
        #expect(machine.fingerprint == fingerprint)
    }

    @Test("verifyAndDecrypt returns the embedded Machine for a valid encrypted file")
    func verifyAndDecryptReturnsMachineForEncryptedFile() throws {
        let signingKey = TestMlDsaKey()
        let licenseKey = "TAMGA-LICENSE-KEY"
        let fingerprint = "machine-fingerprint-xyz"
        let aesKey = Hkdf.deriveMachineFileKey(licenseKey: licenseKey, fingerprint: fingerprint)
        let json = CheckoutFixture.machinePayloadJSON(fingerprint: fingerprint)
        let enc = CheckoutFixture.machineEncryptedEnc(json: json, key: aesKey)
        let sig = CheckoutFixture.machineSign(enc: enc, privateKey: signingKey)
        let pem = CheckoutFixture.wrapMachinePEM(enc: enc, sig: sig, alg: "aes-256-gcm+ml-dsa-87")

        let file = try MachineFile.parse(pem)
        let machine = try file.verifyAndDecrypt(
            scheme: .mlDsa87Sign, publicKey: signingKey.spki,
            licenseKey: licenseKey, fingerprint: fingerprint
        )

        #expect(machine.id == "mach_123")
        #expect(machine.fingerprint == fingerprint)
    }

    @Test("verifyAndDecrypt throws decryptionFailed for the wrong fingerprint on an encrypted file")
    func verifyAndDecryptThrowsForWrongFingerprint() throws {
        // GOTCHA regression: machine-file decryption binds BOTH the license
        // key AND the fingerprint via HKDF's `info` parameter -- a correct
        // license key with the wrong fingerprint must still fail closed.
        let signingKey = TestMlDsaKey()
        let licenseKey = "TAMGA-LICENSE-KEY"
        let realFingerprint = "real-fingerprint"
        let aesKey = Hkdf.deriveMachineFileKey(licenseKey: licenseKey, fingerprint: realFingerprint)
        let json = CheckoutFixture.machinePayloadJSON(fingerprint: realFingerprint)
        let enc = CheckoutFixture.machineEncryptedEnc(json: json, key: aesKey)
        let sig = CheckoutFixture.machineSign(enc: enc, privateKey: signingKey)
        let pem = CheckoutFixture.wrapMachinePEM(enc: enc, sig: sig, alg: "aes-256-gcm+ml-dsa-87")

        let file = try MachineFile.parse(pem)
        // Distinct from signatureVerificationFailed -- the ML-DSA-87 signature
        // over `enc` is genuinely valid here; only the AES-GCM decrypt step
        // (HKDF derives a different key for the wrong fingerprint) fails.
        let expectedMessage =
            "Encrypted machine file failed to decrypt -- verify the license key (and fingerprint, for machine " +
            "files) are correct, or the file may be corrupted."
        #expect(throws: TamgaCheckoutError.decryptionFailed(expectedMessage)) {
            _ = try file.verifyAndDecrypt(
                scheme: .mlDsa87Sign, publicKey: signingKey.spki,
                licenseKey: licenseKey, fingerprint: "wrong-fingerprint"
            )
        }
    }

    @Test("parse throws offlineFileFormat for a missing BEGIN marker")
    func parseThrowsForMissingBeginMarker() {
        #expect(throws: TamgaCheckoutError.offlineFileFormat("Missing '-----BEGIN MACHINE FILE-----' marker.")) {
            _ = try MachineFile.parse("not a pem file\n-----END MACHINE FILE-----")
        }
    }

    @Test("parse throws offlineFileFormat for malformed base64 body")
    func parseThrowsForMalformedBase64() {
        let pem = "-----BEGIN MACHINE FILE-----\nnot valid base64!!!\n-----END MACHINE FILE-----"
        #expect(throws: TamgaCheckoutError.offlineFileFormat("Machine file body is not valid base64.")) {
            _ = try MachineFile.parse(pem)
        }
    }

    @Test("parse throws offlineFileFormat for a body that's valid base64 but not valid certificate JSON")
    func parseThrowsForMalformedCertificateJSON() {
        let body = Data("not a certificate".utf8).base64EncodedString()
        let pem = "-----BEGIN MACHINE FILE-----\n\(body)\n-----END MACHINE FILE-----"
        #expect(throws: TamgaCheckoutError.offlineFileFormat(
            "Machine file certificate JSON is malformed: unexpected value")) {
            _ = try MachineFile.parse(pem)
        }
    }

    @Test("verify returns false for a malformed base64 signature")
    func verifyReturnsFalseForMalformedBase64Signature() throws {
        let key = TestMlDsaKey()
        let pem = CheckoutFixture.wrapMachinePEM(enc: "AA==", sig: "not valid base64!!!", alg: "base64+ml-dsa-87")

        let file = try MachineFile.parse(pem)
        #expect(try !file.verify(scheme: .mlDsa87Sign, publicKey: key.spki))
    }

    @Test("verifyAndDecrypt throws offlineFileFormat when enc is not valid base64")
    func verifyAndDecryptThrowsForMalformedEncBase64() throws {
        let key = TestMlDsaKey()
        let enc = "not valid base64!!!"
        let sig = CheckoutFixture.machineSign(enc: enc, privateKey: key)
        let pem = CheckoutFixture.wrapMachinePEM(enc: enc, sig: sig, alg: "base64+ml-dsa-87")

        let file = try MachineFile.parse(pem)
        #expect(throws: TamgaCheckoutError.offlineFileFormat("Machine file 'enc' is not valid base64.")) {
            _ = try file.verifyAndDecrypt(
                scheme: .mlDsa87Sign, publicKey: key.spki,
                licenseKey: "unused", fingerprint: "unused"
            )
        }
    }

    @Test("verifyAndDecrypt throws offlineFileFormat for a decoded payload that's not valid resource JSON")
    func verifyAndDecryptThrowsForMalformedPayloadJSON() throws {
        let key = TestMlDsaKey()
        let enc = Data("not resource json".utf8).base64EncodedString()
        let sig = CheckoutFixture.machineSign(enc: enc, privateKey: key)
        let pem = CheckoutFixture.wrapMachinePEM(enc: enc, sig: sig, alg: "base64+ml-dsa-87")

        let file = try MachineFile.parse(pem)
        #expect(throws: TamgaCheckoutError.offlineFileFormat(
            "Machine file payload JSON is malformed: unexpected value")) {
            _ = try file.verifyAndDecrypt(
                scheme: .mlDsa87Sign, publicKey: key.spki,
                licenseKey: "unused", fingerprint: "unused"
            )
        }
    }

    /// Every one of these is a malformed encrypted `enc`, and none may reach
    /// AES-GCM. The single-blob shapes matter most: they are exactly what this
    /// SDK used to hand the decryptor, and what it must now refuse.
    @Test(
        "verifyAndDecrypt throws offlineFileFormat for malformed encrypted enc framings",
        arguments: [
            // one blob, far too short; one blob of plausible length; valid base64, still no dot
            (Data([0x01, 0x02, 0x03]).base64EncodedString(), Framing.parts(1)),
            (Data(repeating: 0x41, count: 64).base64EncodedString(), Framing.parts(1)),
            ("AAAAAAAAAAAAAAAA", Framing.parts(1)),
            ("not-base64.also-not-base64", Framing.notBase64),   // dot pair, neither half decodes
            ("QUFBQUFBQUFBQUFB.", Framing.shortCiphertext),      // 12-byte nonce, empty ciphertext half
            (".QUFBQUFBQUFBQUFB", Framing.nonce(0)),             // empty nonce half
            ("QQ==.QUFBQUFBQUFBQUFBQUFBQQ==", Framing.nonce(1)), // 1-byte nonce, not 12
            ("QUFBQUFBQUFBQUFB.QUFB", Framing.shortCiphertext),  // ciphertext shorter than the GCM tag
            ("QUFBQUFBQUFBQUFB.QUFB.QUFB", Framing.parts(3))     // three parts, not two
        ]
    )
    func verifyAndDecryptThrowsForMalformedEncryptedFraming(enc: String, message: String) throws {
        let key = TestMlDsaKey()
        let sig = CheckoutFixture.machineSign(enc: enc, privateKey: key)
        let pem = CheckoutFixture.wrapMachinePEM(enc: enc, sig: sig, alg: "aes-256-gcm+ml-dsa-87")

        let file = try MachineFile.parse(pem)
        #expect(throws: TamgaCheckoutError.offlineFileFormat(message)) {
            _ = try file.verifyAndDecrypt(
                scheme: .mlDsa87Sign, publicKey: key.spki,
                licenseKey: "unused", fingerprint: "unused"
            )
        }
    }

    @Test("validateTtl accepts values within (0, 31536000]")
    func validateTtlAcceptsValidRange() throws {
        try MachineFile.validateTtl(1)
        try MachineFile.validateTtl(MachineFile.maxTtlSeconds)
    }

    @Test("validateTtl throws ttlInvalid for zero, negative, and over-max values")
    func validateTtlRejectsInvalidValues() {
        for invalid in [0, -1, MachineFile.maxTtlSeconds + 1] {
            #expect(throws: TamgaCheckoutError.ttlInvalid(
                "ttl must be > 0 and <= 31536000 (365 days); got \(invalid).")) {
                try MachineFile.validateTtl(invalid)
            }
        }
    }
}

/// The decryptor's framing errors, by the step that refuses them.
private enum Framing {
    static func parts(_ count: Int) -> String {
        "Encrypted machine file 'enc' is not the expected '<nonce_b64>.<cipher_b64>' pair "
            + "(found \(count) dot-separated part(s))."
    }

    static func nonce(_ length: Int) -> String {
        "Encrypted machine file nonce is \(length) bytes, expected 12."
    }

    static let notBase64 = "Encrypted machine file 'enc' halves are not both valid base64."
    static let shortCiphertext =
        "Encrypted machine file ciphertext is shorter than the 16-byte GCM tag it must contain."
}
