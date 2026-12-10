import Foundation
import Testing

@testable import Tamga

/// The adversarial half of the server-fixture suite: what a holder of a real,
/// validly-signed `.machine` file can do to it, and what must happen when they
/// do.
///
/// The signature covers `enc` and nothing else. `alg` and `sig` sit outside it,
/// so on a file that otherwise verifies perfectly, `alg` is entirely
/// attacker-chosen -- which is what makes strict parsing of it a security
/// property rather than tidiness. Split from
/// `MachineFileServerFixtureTests` only to keep each file under the 400-line
/// lint ceiling; the two share `MachineFileFixture`.
@Suite("MachineFile — server-issued fixtures, adversarial")
struct MachineFileServerFixtureAdversarialTests {
    // MARK: - Tampering

    @Test(
        "a tampered enc fails signature verification, before any decode or decrypt is attempted",
        arguments: MachineFileFixture.all
    )
    func tamperedEncFailsSignatureVerification(fixture: MachineFileFixture) throws {
        let certificate = try fixture.certificate()
        let tampered = MachineFileFixture.tampering(certificate.enc)
        #expect(tampered != certificate.enc)

        let file = try MachineFile.parse(try fixture.rewrapped(enc: tampered))
        let scheme = try #require(fixture.licenseScheme)
        let publicKey = try #require(fixture.publicKey)

        #expect(try !file.verify(scheme: scheme, publicKey: publicKey))

        let error = checkoutError {
            _ = try file.verifyAndDecrypt(
                scheme: scheme, publicKey: publicKey,
                licenseKey: fixture.licenseKey ?? "", fingerprint: fixture.fingerprint
            )
        }
        // The tampering leaves `enc` structurally intact -- still valid base64,
        // still a two-part dot pair where it was one -- so a verifier that
        // decoded or decrypted first would get as far as an AES-GCM tag failure
        // or a JSON parse error and report one of those. Landing on
        // `signatureVerificationFailed` is what proves nothing downstream ran.
        #expect(error?.caseName == "signatureVerificationFailed")
    }

    @Test(
        "the wrong fingerprint fails decryption, distinctly from a signature failure",
        arguments: MachineFileFixture.all.filter(\.encrypted)
    )
    func wrongFingerprintFailsDecryption(fixture: MachineFileFixture) throws {
        let file = try MachineFile.parse(fixture.pem())
        let scheme = try #require(fixture.licenseScheme)
        let publicKey = try #require(fixture.publicKey)

        let error = checkoutError {
            _ = try file.verifyAndDecrypt(
                scheme: scheme, publicKey: publicKey,
                licenseKey: fixture.licenseKey ?? "",
                fingerprint: "not-the-machine-this-was-issued-for"
            )
        }
        // The signature over `enc` is genuinely valid; only the HKDF-derived
        // key differs, so this must not be reported as a forgery.
        #expect(error?.caseName == "decryptionFailed")
    }

    @Test(
        "the wrong license key fails decryption",
        arguments: MachineFileFixture.all.filter(\.encrypted)
    )
    func wrongLicenseKeyFailsDecryption(fixture: MachineFileFixture) throws {
        let file = try MachineFile.parse(fixture.pem())
        let scheme = try #require(fixture.licenseScheme)
        let publicKey = try #require(fixture.publicKey)

        let error = checkoutError {
            _ = try file.verifyAndDecrypt(
                scheme: scheme, publicKey: publicKey,
                licenseKey: "TAMGA-WRONG-LICENSE-KEY", fingerprint: fixture.fingerprint
            )
        }
        #expect(error?.caseName == "decryptionFailed")
    }

    // MARK: - alg

    /// `alg` is outside the signature, so an attacker can rewrite it on a file
    /// that still verifies. Every rewrite but the two exact values must be
    /// refused, including the pre-ML-DSA strings an older server emitted.
    @Test(
        "alg rewrites are rejected even though the signature still verifies",
        arguments: MachineFileFixture.all.filter { !$0.encrypted }
    )
    func rewrittenAlgStringsAreRejected(fixture: MachineFileFixture) throws {
        let scheme = try #require(fixture.licenseScheme)
        let publicKey = try #require(fixture.publicKey)
        let rewrites = [
            "base64+ed25519+v2", "base64+ecdsa-p384+v2", "base64+rsa-sha256+v2", "base64+ml-dsa-87+v2",
            "base64+ml-dsa-65", "xbase64+ml-dsa-87", "base64+ml-dsa-87junk", "base64", ""
        ]

        for alg in rewrites {
            let file = try MachineFile.parse(try fixture.rewrapped(alg: alg))
            let error = checkoutError { _ = try file.verify(scheme: scheme, publicKey: publicKey) }
            #expect(error?.caseName == "unsupportedAlgorithm", "alg '\(alg)' should have been rejected")
        }
    }

    /// Swapping the encoding prefix re-points the payload branch at a decoder
    /// the bytes were never framed for. It must fail cleanly rather than reach
    /// a decrypt.
    @Test(
        "an encoding prefix that contradicts the payload fails cleanly",
        arguments: MachineFileFixture.all.filter { !$0.encrypted && !$0.expired }
    )
    func swappedEncodingPrefixFailsCleanly(fixture: MachineFileFixture) throws {
        let scheme = try #require(fixture.licenseScheme)
        let publicKey = try #require(fixture.publicKey)

        let file = try MachineFile.parse(try fixture.rewrapped(alg: OfflineFileAlgorithm.encrypted.rawValue))
        let error = checkoutError {
            _ = try file.verifyAndDecrypt(
                scheme: scheme, publicKey: publicKey,
                licenseKey: fixture.licenseKey ?? "", fingerprint: fixture.fingerprint
            )
        }
        // No dot in a plain file's `enc`, so the dot-separated reader refuses it
        // as malformed rather than slicing a nonce out of the payload.
        #expect(error?.caseName == "offlineFileFormat")
    }

    /// The mirror of `swappedEncodingPrefixFailsCleanly`, and a standing guard
    /// on `Data(base64Encoded:)` being used STRICTLY here: with
    /// `.ignoreUnknownCharacters` the decoder would drop the `.` and decode
    /// `nonce_b64 + cipher_b64` as one stream, which reconstructs the bytes by
    /// accident. If anyone makes this decoder forgiving, this test notices.
    @Test(
        "an encrypted enc relabelled as plain base64 is refused, not leniently decoded",
        arguments: MachineFileFixture.all.filter(\.encrypted)
    )
    func dotSeparatedEncIsNotAcceptedAsPlainBase64(fixture: MachineFileFixture) throws {
        let file = try MachineFile.parse(try fixture.rewrapped(alg: OfflineFileAlgorithm.plain.rawValue))
        let scheme = try #require(fixture.licenseScheme)
        let publicKey = try #require(fixture.publicKey)

        let error = checkoutError {
            _ = try file.verifyAndDecrypt(
                scheme: scheme, publicKey: publicKey,
                licenseKey: fixture.licenseKey ?? "", fingerprint: fixture.fingerprint
            )
        }
        #expect(error?.caseName == "offlineFileFormat")
    }

    // MARK: - Scheme

    @Test(
        "a licence scheme other than ML_DSA_87_SIGN is refused before anything else happens",
        arguments: MachineFileFixture.all
    )
    func removedSchemesAreRefusedUpFront(fixture: MachineFileFixture) throws {
        let file = try MachineFile.parse(fixture.pem())
        let publicKey = try #require(fixture.publicKey)

        for wire in ["ED25519_SIGN", "ECDSA_P256_SIGN", "ECDSA_P384_SIGN", "RSA_2048_JWT_RS256"] {
            let error = checkoutError {
                _ = try file.verify(scheme: LicenseScheme(wireValue: wire), publicKey: publicKey)
            }
            #expect(error?.caseName == "schemeNotSupported", "\(wire)")
        }
    }

    @Test("a server fixture does not verify under another account's key", arguments: MachineFileFixture.all)
    func otherKeyIsRejected(fixture: MachineFileFixture) throws {
        let file = try MachineFile.parse(fixture.pem())
        #expect(try !file.verify(scheme: .mlDsa87Sign, publicKey: TestMlDsaKey().spki))
    }
}
