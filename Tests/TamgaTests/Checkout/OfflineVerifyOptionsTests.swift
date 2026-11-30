import Foundation
import Testing

@testable import Tamga

@Suite("Offline verification: licence options")
struct OfflineVerifyOptionsTests {
    static let now = SignedFileBuilder.issuedAt + 3600
    let builder = SignedFileBuilder()

    private func verify(
        _ spec: SignedFileBuilder.License, options: LicenseVerifyOptions = LicenseVerifyOptions(),
        licenseKey: String = SignedFileBuilder.licenseKey
    ) throws -> VerifiedLicenseFile {
        try LicenseFile.parse(builder.licenseFile(spec)).verifyWithClaims(
            signingKeys: [builder.signingKey], licenseKey: licenseKey, now: Self.now, options: options)
    }

    private func error(
        _ spec: SignedFileBuilder.License, options: LicenseVerifyOptions = LicenseVerifyOptions(),
        licenseKey: String = SignedFileBuilder.licenseKey
    ) -> TamgaCheckoutError? {
        checkoutError { _ = try verify(spec, options: options, licenseKey: licenseKey) }
    }

    // MARK: B1

    @Test("a verified licence exposes the signed ids, entitlements and the raw payload")
    func exposesEveryNewField() throws {
        var spec = SignedFileBuilder.License()
        spec.entitlements = ["API", "EXPORT"]
        let verified = try verify(spec)

        #expect(verified.license.productId == CheckoutFixture.productId)
        #expect(verified.license.policyId == CheckoutFixture.policyId)
        #expect(verified.license.entitlements == ["API", "EXPORT"])
        #expect(verified.rawPayload == builder.licenseJSON(spec))
    }

    @Test("a file with no entitlements field reports nil, not an empty list")
    func absentEntitlementsAreNil() throws {
        #expect(try verify(SignedFileBuilder.License()).license.entitlements == nil)
    }

    @Test("a verified licence without product_id or policy_id is refused")
    func missingIdsAreAPayloadError() {
        var noProduct = SignedFileBuilder.License()
        noProduct.productId = nil
        var noPolicy = SignedFileBuilder.License()
        noPolicy.policyId = nil
        for spec in [noProduct, noPolicy] {
            guard case .offlineFileFormat = error(spec) else {
                Issue.record("expected offlineFileFormat")
                continue
            }
        }
    }

    // MARK: B3

    @Test("expected product: match passes, another product throws productMismatch")
    func productPin() throws {
        let pin = LicenseVerifyOptions(expectedProductId: CheckoutFixture.productId)
        _ = try verify(SignedFileBuilder.License(), options: pin)

        var other = SignedFileBuilder.License()
        other.productId = "prod-other"
        #expect(error(other, options: pin) == .productMismatch(
            expected: CheckoutFixture.productId, actual: "prod-other"))
    }

    @Test("expected policies: member passes, a stranger throws policyMismatch")
    func policyPin() throws {
        _ = try verify(SignedFileBuilder.License(),
                       options: LicenseVerifyOptions(expectedPolicyIds: ["x", CheckoutFixture.policyId]))
        #expect(error(SignedFileBuilder.License(),
                      options: LicenseVerifyOptions(expectedPolicyIds: ["x"]))
            == .policyMismatch(expected: ["x"], actual: CheckoutFixture.policyId))
    }

    @Test("requireEncrypted refuses a plain file and accepts an encrypted one")
    func requireEncrypted() throws {
        let options = LicenseVerifyOptions(requireEncrypted: true)
        #expect(error(SignedFileBuilder.License(), options: options) == .encryptionRequired)

        var encrypted = SignedFileBuilder.License()
        encrypted.encrypted = true
        _ = try verify(encrypted, options: options)
    }

    @Test("requireExpiry refuses a file without exp and accepts one with it")
    func requireExpiry() throws {
        let options = LicenseVerifyOptions(requireExpiry: true)
        #expect(error(SignedFileBuilder.License(), options: options) == .expiryRequired)

        var bounded = SignedFileBuilder.License()
        bounded.exp = Self.now + 100
        _ = try verify(bounded, options: options)
    }

    @Test("a suspended licence throws licenseSuspended carrying the verified licence")
    func suspendedCarriesThePayload() {
        var spec = SignedFileBuilder.License()
        spec.suspended = true
        guard case .licenseSuspended(let license, let claims) = error(spec) else {
            Issue.record("expected licenseSuspended")
            return
        }
        #expect(license.id == CheckoutFixture.licenseId)
        #expect(claims.jti == "jti-1")
    }

    @Test("an expired licence throws licenseExpired, with 60 s of tolerance")
    func expiredCarriesThePayload() throws {
        var spec = SignedFileBuilder.License()
        spec.expiry = "2026-01-01T01:00:00Z" // 1767229200 = issuedAt + 3600
        _ = try LicenseFile.parse(builder.licenseFile(spec)).verifyWithClaims(
            signingKeys: [builder.signingKey], licenseKey: SignedFileBuilder.licenseKey,
            now: 1_767_229_200 + 60)

        let late = checkoutError {
            _ = try LicenseFile.parse(builder.licenseFile(spec)).verifyWithClaims(
                signingKeys: [builder.signingKey], licenseKey: SignedFileBuilder.licenseKey,
                now: 1_767_229_200 + 61)
        }
        guard case .licenseExpired(let license, _) = late else {
            Issue.record("expected licenseExpired")
            return
        }
        #expect(license.expiry != nil)
    }

    @Test("enforceLicenseState false lets suspended and expired licences through")
    func stateEnforcementCanBeDisabled() throws {
        var spec = SignedFileBuilder.License()
        spec.suspended = true
        spec.expiry = "2026-01-01T00:00:00Z"
        _ = try verify(spec, options: LicenseVerifyOptions(enforceLicenseState: false))
        #expect(LicenseVerifyOptions().enforceLicenseState)
    }

    @Test("required entitlements: present passes, missing and unavailable fail closed")
    func entitlements() throws {
        var spec = SignedFileBuilder.License()
        spec.entitlements = ["API"]
        _ = try verify(spec, options: LicenseVerifyOptions(requiredEntitlements: ["API"]))
        #expect(error(spec, options: LicenseVerifyOptions(requiredEntitlements: ["API", "PRO"]))
            == .entitlementsMissing(["PRO"]))
        #expect(error(SignedFileBuilder.License(),
                      options: LicenseVerifyOptions(requiredEntitlements: ["API"]))
            == .entitlementsUnavailable)
    }

    @Test("entitlement matching is exact and case-sensitive")
    func entitlementsAreCaseSensitive() throws {
        var spec = SignedFileBuilder.License()
        spec.entitlements = ["pro"]
        #expect(error(spec, options: LicenseVerifyOptions(requiredEntitlements: ["Pro"]))
            == .entitlementsMissing(["Pro"]))
        _ = try verify(spec, options: LicenseVerifyOptions(requiredEntitlements: ["pro"]))
    }

    // MARK: Order: product and policy before time and state

    @Test("an expired, suspended or not-yet-valid file of another product is PRODUCT_MISMATCH")
    func productBeatsTimeAndState() {
        let pin = LicenseVerifyOptions(expectedProductId: CheckoutFixture.productId)
        var expired = SignedFileBuilder.License()
        expired.productId = "prod-other"
        expired.expiry = "2026-01-01T00:00:00Z"
        var suspended = expired
        suspended.expiry = nil
        suspended.suspended = true
        var fileExpired = expired
        fileExpired.expiry = nil
        fileExpired.exp = Self.now - 3600
        var future = expired
        future.expiry = nil
        future.iat = Self.now + 3600

        for (name, spec) in [("expiry", expired), ("suspended", suspended),
                             ("file exp", fileExpired), ("future iat", future)] {
            #expect(error(spec, options: pin) == .productMismatch(
                expected: CheckoutFixture.productId, actual: "prod-other"), "\(name)")
        }
    }

    @Test("an expired or suspended file of another policy is POLICY_MISMATCH")
    func policyBeatsTimeAndState() {
        let pin = LicenseVerifyOptions(expectedPolicyIds: ["pol-wanted"])
        var expired = SignedFileBuilder.License()
        expired.expiry = "2026-01-01T00:00:00Z"
        var suspended = SignedFileBuilder.License()
        suspended.suspended = true
        for spec in [expired, suspended] {
            #expect(error(spec, options: pin)
                == .policyMismatch(expected: ["pol-wanted"], actual: CheckoutFixture.policyId))
        }
    }

    @Test("with the right product, the state errors still carry the verified licence")
    func stateErrorsStillCarryThePayload() {
        let pin = LicenseVerifyOptions(expectedProductId: CheckoutFixture.productId)
        var spec = SignedFileBuilder.License()
        spec.suspended = true
        guard case .licenseSuspended(let license, _) = error(spec, options: pin) else {
            Issue.record("expected licenseSuspended")
            return
        }
        #expect(license.productId == CheckoutFixture.productId)
    }

    // MARK: Always-on checks

    @Test("a plain file signed for another key throws licenseKeyMismatch")
    func plainFileKeyBinding() {
        #expect(error(SignedFileBuilder.License(), licenseKey: "SOMEONE-ELSE") == .licenseKeyMismatch)
    }

    @Test("an issued-at beyond the 60 s skew throws fileNotYetValid")
    func futureIat() throws {
        var spec = SignedFileBuilder.License()
        spec.iat = Self.now + 61
        #expect(error(spec) == .fileNotYetValid(iat: Self.now + 61))
        spec.iat = Self.now + 60
        _ = try verify(spec)
    }

    @Test("the signature is checked before the payload is looked at")
    func signatureComesFirst() {
        var spec = SignedFileBuilder.License()
        spec.productId = "prod-other"
        let forged = SignedFileBuilder()
        do {
            _ = try LicenseFile.parse(forged.licenseFile(spec)).verifyWithClaims(
                signingKeys: [builder.signingKey], licenseKey: SignedFileBuilder.licenseKey,
                now: Self.now, options: LicenseVerifyOptions(expectedProductId: CheckoutFixture.productId))
            Issue.record("a file signed by a stranger must not verify")
        } catch {
            // Whatever the label, it must not be the payload-derived one.
            #expect(error as? TamgaCheckoutError != .productMismatch(
                expected: CheckoutFixture.productId, actual: "prod-other"))
        }
    }

    @Test("ConstantTime.equals agrees with ==, including length differences")
    func constantTimeEquals() {
        #expect(ConstantTime.equals("abc", "abc"))
        #expect(!ConstantTime.equals("abc", "abd"))
        #expect(!ConstantTime.equals("abc", "abcd"))
        #expect(!ConstantTime.equals("", "a"))
        #expect(ConstantTime.equals("", ""))
    }
}
