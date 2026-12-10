import Foundation
import Testing

@testable import Tamga

/// The expiry lives inside the signature.
///
/// A `ttl` that lived only in the JSON:API envelope around the certificate
/// would make a 24-hour trial file cryptographically valid forever: the client
/// is the attacker, so any check built on the envelope is bypassed by keeping
/// -- or redistributing -- the raw certificate string.
@Suite("LicenseFile signed expiry")
struct LicenseFileExpiryTests {
    private static let exp: Int64 = 1_767_229_200

    private func pem(exp: Int64?, key: TestMlDsaKey) -> String {
        let json = CheckoutFixture.licensePayloadJSON(exp: exp)
        let enc = CheckoutFixture.plainEnc(json: json)
        let sig = CheckoutFixture.licenseSign(enc: enc, privateKey: key)
        return CheckoutFixture.wrapLicensePEM(enc: enc, sig: sig, alg: "base64+ml-dsa-87")
    }

    @Test("an expired file is refused even though its signature is valid")
    func expiredFileIsRefused() throws {
        let key = TestMlDsaKey()
        let file = try LicenseFile.parse(pem(exp: Self.exp, key: key))

        #expect(throws: TamgaCheckoutError.expired(Self.exp)) {
            _ = try file.verifyWithClaims(
                publicKey: key.spki,
                licenseKey: "TEST-LICENSE-KEY",
                now: Self.exp + 3600
            )
        }
    }

    @Test("a file within its ttl verifies and exposes its claims")
    func fileWithinTtlVerifies() throws {
        let key = TestMlDsaKey()
        let file = try LicenseFile.parse(pem(exp: Self.exp, key: key))

        let (_, claims) = try file.verifyWithClaims(
            publicKey: key.spki,
            licenseKey: "TEST-LICENSE-KEY",
            now: Self.exp - 3600
        )
        #expect(claims.exp == Self.exp)
        #expect(claims.jti == "test-jti")
        #expect(claims.kid == "test-kid")
    }

    @Test("a file without an exp claim never expires")
    func fileWithoutExpNeverExpires() throws {
        // Checkout without a `ttl` produces no `exp`. That must read as
        // perpetual, not as "expired at the epoch".
        let key = TestMlDsaKey()
        let file = try LicenseFile.parse(pem(exp: nil, key: key))

        let (_, claims) = try file.verifyWithClaims(
            publicKey: key.spki,
            licenseKey: "TEST-LICENSE-KEY",
            now: OfflineChecks.latestClock
        )
        #expect(claims.exp == nil)
    }

    @Test("clock skew tolerance is seconds, not hours")
    func clockSkewToleranceIsSmall() throws {
        // A generous allowance would just be a free extension on every expired
        // file, since the clock belongs to the attacker.
        let key = TestMlDsaKey()
        let file = try LicenseFile.parse(pem(exp: Self.exp, key: key))
        let publicKey = key.spki

        _ = try file.verifyWithClaims(
            publicKey: publicKey, licenseKey: "TEST-LICENSE-KEY", now: Self.exp + 30
        )

        #expect(throws: TamgaCheckoutError.expired(Self.exp)) {
            _ = try file.verifyWithClaims(
                publicKey: publicKey, licenseKey: "TEST-LICENSE-KEY", now: Self.exp + 600
            )
        }
    }

    @Test("a pre-ML-DSA alg string is refused outright, even over a valid ML-DSA signature")
    func legacyAlgIsRefused() throws {
        // `alg` is unsigned: accepting an old value would let anyone relabel a
        // file and reach a code path this SDK no longer has.
        let key = TestMlDsaKey()
        let json = CheckoutFixture.licensePayloadJSON()
        let enc = CheckoutFixture.plainEnc(json: json)
        let sig = CheckoutFixture.licenseSign(enc: enc, privateKey: key)
        let v1 = CheckoutFixture.wrapLicensePEM(enc: enc, sig: sig, alg: "base64+ed25519")

        let file = try LicenseFile.parse(v1)
        #expect(throws: TamgaCheckoutError.unsupportedAlgorithm(
            "Unsupported license file algorithm: 'base64+ed25519'. Only 'base64+ml-dsa-87' and "
                + "'aes-256-gcm+ml-dsa-87' are accepted; any other algorithm comes from a server that "
                + "predates ML-DSA-87 signing.")) {
            _ = try file.verify(publicKey: key.spki)
        }
    }
}
