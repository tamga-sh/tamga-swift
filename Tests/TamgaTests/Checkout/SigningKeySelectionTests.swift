import Crypto
import Foundation
import Testing

@testable import Tamga

/// Verifying an offline file against a *set* of keys rather than one key.
///
/// The behaviour under test is a discrimination, so almost every case here is
/// a pair: the same failure to verify has to come back as two different errors
/// depending on whether the key the file names is one we hold.
@Suite("Signing-key selection")
struct SigningKeySelectionTests {
    // MARK: - Fixtures

    /// An ML-DSA-87 keypair plus the two forms the SDK deals in: the published
    /// base64 string, and the `TamgaSigningKey` derived from it.
    struct Keypair {
        let privateKey: TestMlDsaKey
        var publishedPublicKey: String { privateKey.spkiBase64 }
        var signingKey: TamgaSigningKey { .mlDsa87(publicKey: publishedPublicKey) }
        var retiredSigningKey: TamgaSigningKey {
            TamgaSigningKey(
                kid: signingKey.kid, publicKey: publishedPublicKey,
                status: TamgaSigningKey.retiredStatus,
                created: Date(timeIntervalSince1970: 1), retired: Date(timeIntervalSince1970: 2)
            )
        }
        init() { privateKey = TestMlDsaKey() }
    }

    /// A licence payload carrying a caller-chosen `kid`, so the claim can be
    /// made to agree or disagree with the key that actually signs the file.
    static func licensePayload(kid: String, exp: Int64? = nil) -> Data {
        let expField = exp.map { ",\"exp\":\($0)" } ?? ""
        return Data("""
        {"data":{"id":"lic_123","type":"licenses","attributes":{"key":"K","suspended":false,\
        "product_id":"prod-1","policy_id":"pol-1"}},\
        "meta":{"iat":1767225600,"jti":"jti-1","kid":"\(kid)"\(expField)}}
        """.utf8)
    }

    /// A plain `.lic` file signed by `signer`, whose payload names `kid`.
    static func plainLicense(signedBy signer: Keypair, claimingKid kid: String? = nil,
                             exp: Int64? = nil) -> String {
        let payload = licensePayload(kid: kid ?? signer.signingKey.kid, exp: exp)
        let enc = CheckoutFixture.plainEnc(json: payload)
        return CheckoutFixture.wrapLicensePEM(
            enc: enc,
            sig: CheckoutFixture.licenseSign(enc: enc, privateKey: signer.privateKey),
            alg: "base64+ml-dsa-87"
        )
    }

    /// An AES-256-GCM `.lic` file, where the `kid` claim sits inside the
    /// ciphertext and is unreadable without the licence key.
    static func encryptedLicense(signedBy signer: Keypair, licenseKey: String,
                                 claimingKid kid: String? = nil) -> String {
        let payload = licensePayload(kid: kid ?? signer.signingKey.kid)
        let enc = CheckoutFixture.encryptedEnc(
            json: payload, key: Hkdf.deriveLicenseFileKey(licenseKey: licenseKey))
        return CheckoutFixture.wrapLicensePEM(
            enc: enc,
            sig: CheckoutFixture.licenseSign(enc: enc, privateKey: signer.privateKey),
            alg: "aes-256-gcm+ml-dsa-87"
        )
    }

    static let issuedAt: Int64 = 1_767_225_600

    // MARK: - Rotation: the case that used to look like a forgery

    /// The headline case. A file signed by a key that has since been retired
    /// verifies against the published set, and reports which key it verified
    /// under so the caller can see the file predates the rotation.
    @Test("a file signed before a rotation still verifies, under the retired key")
    func fileSignedByARetiredKeyVerifies() throws {
        let old = Keypair()
        let current = Keypair()
        let file = try LicenseFile.parse(Self.plainLicense(signedBy: old))

        // Newest first, exactly as `list_signing_keys` orders them, so the
        // active key is tried and rejected before the retired one is reached.
        let keys = [current.signingKey, old.retiredSigningKey]

        let verified = try file.verifyWithClaims(signingKeys: keys, licenseKey: "K", now: Self.issuedAt)
        #expect(verified.key.kid == old.signingKey.kid)
        #expect(verified.key.isRetired)
        #expect(verified.claims.kid == old.signingKey.kid)
        #expect(verified.license.id == "lic_123")
    }

    /// The same file against only the current key -- the pre-change behaviour,
    /// kept as a test so the thing being fixed stays visible.
    @Test("against the current key alone, the same file is indistinguishable from a forgery")
    func withoutTheKeySetRotationLooksLikeTampering() throws {
        let old = Keypair()
        let current = Keypair()
        let file = try LicenseFile.parse(Self.plainLicense(signedBy: old))

        let currentOnly = try #require(current.signingKey.publicKeyBytes)
        let rotated = checkoutError {
            _ = try file.verifyWithClaims(publicKey: currentOnly, licenseKey: "K", now: Self.issuedAt)
        }

        let forged = try LicenseFile.parse(
            CheckoutFixture.wrapLicensePEM(
                enc: CheckoutFixture.plainEnc(json: Self.licensePayload(kid: current.signingKey.kid)),
                sig: CheckoutFixture.licenseSign(enc: "different-bytes", privateKey: current.privateKey),
                alg: "base64+ml-dsa-87"
            )
        )
        let tampered = checkoutError {
            _ = try forged.verifyWithClaims(publicKey: currentOnly, licenseKey: "K", now: Self.issuedAt)
        }

        // Same case, same message, no way to tell them apart.
        #expect(rotated?.caseName == "signatureVerificationFailed")
        #expect(tampered?.caseName == "signatureVerificationFailed")
        #expect(rotated == tampered)
    }

    @Test("a file signed by the active key verifies and reports it as active")
    func fileSignedByTheActiveKeyVerifies() throws {
        let current = Keypair()
        let file = try LicenseFile.parse(Self.plainLicense(signedBy: current))

        let verified = try file.verifyWithClaims(
            signingKeys: [current.signingKey], licenseKey: "K", now: Self.issuedAt)
        #expect(verified.key.isRetired == false)
    }

    // MARK: - The discrimination

    /// A key we do not hold and a forged file are the same failure: telling
    /// them apart would mean reading a payload no trusted key vouched for.
    @Test("a file signed by a key outside the set is an invalid signature naming the set's kids")
    func foreignKeyIsAnInvalidSignature() throws {
        let stranger = Keypair()
        let held = Keypair()
        let file = try LicenseFile.parse(Self.plainLicense(signedBy: stranger))

        let error = signingKeyError {
            _ = try file.verifyWithClaims(
                signingKeys: [held.signingKey], licenseKey: "K", now: Self.issuedAt)
        }

        #expect(error == .signatureVerificationFailed(available: [held.signingKey.kid]))
    }

    // MARK: - Encrypted files

    /// The licence key would let a verifier decrypt the payload and read its
    /// `kid`; it must not, so the outcome cannot depend on the licence key.
    @Test("an encrypted file under a foreign key fails the same way with or without its licence key",
          arguments: ["LICENCE-KEY-1", "WRONG-KEY"])
    func encryptedFileUnderAForeignKeyIsNeverDecrypted(licenseKey: String) throws {
        let stranger = Keypair()
        let held = Keypair()
        let file = try LicenseFile.parse(
            Self.encryptedLicense(signedBy: stranger, licenseKey: "LICENCE-KEY-1"))

        let error = signingKeyError {
            _ = try file.verifyWithClaims(
                signingKeys: [held.signingKey], licenseKey: licenseKey, now: Self.issuedAt)
        }
        #expect(error == .signatureVerificationFailed(available: [held.signingKey.kid]))
    }

    @Test("an encrypted file signed by a retired key verifies and decrypts")
    func encryptedFileVerifiesUnderARetiredKey() throws {
        let old = Keypair()
        let current = Keypair()
        let file = try LicenseFile.parse(
            Self.encryptedLicense(signedBy: old, licenseKey: "LICENCE-KEY-1"))

        let verified = try file.verifyWithClaims(
            signingKeys: [current.signingKey, old.retiredSigningKey],
            licenseKey: "LICENCE-KEY-1", now: Self.issuedAt)
        #expect(verified.key.kid == old.signingKey.kid)
        #expect(verified.license.key == "K")
    }

    // MARK: - The convenience form

    @Test("verifyAndDecrypt(signingKeys:) returns the licence and enforces expiry")
    func convenienceFormWorks() throws {
        let signer = Keypair()
        let notYetExpired = Int64(Date().timeIntervalSince1970) + 86_400
        let file = try LicenseFile.parse(Self.plainLicense(signedBy: signer, exp: notYetExpired))

        let license = try file.verifyAndDecrypt(signingKeys: [signer.signingKey], licenseKey: "K")
        #expect(license.id == "lic_123")

        let stale = try LicenseFile.parse(
            Self.plainLicense(signedBy: signer, exp: Int64(Date().timeIntervalSince1970) - 86_400))
        let error = checkoutError {
            _ = try stale.verifyAndDecrypt(signingKeys: [signer.signingKey], licenseKey: "K")
        }
        #expect(error?.caseName == "expired")
    }
}

/// Runs `body`, expecting a `TamgaSigningKeyError`, and hands it back so a
/// caller can assert which one -- the mirror of `checkoutError`, and separate
/// from it precisely because the two types are what a caller now discriminates
/// on.
func signingKeyError(
    _ body: () throws -> Void,
    sourceLocation: SourceLocation = #_sourceLocation
) -> TamgaSigningKeyError? {
    do {
        try body()
        Issue.record("expected a TamgaSigningKeyError, but the call succeeded", sourceLocation: sourceLocation)
        return nil
    } catch let error as TamgaSigningKeyError {
        return error
    } catch {
        Issue.record("expected a TamgaSigningKeyError, got \(error)", sourceLocation: sourceLocation)
        return nil
    }
}
