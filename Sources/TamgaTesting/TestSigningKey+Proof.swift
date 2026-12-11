import Foundation
import Tamga

/// An offline proof v3 payload for `TestSigningKey.offlineProof`, for **tests
/// only**: the facts an app needs offline about one account, licence and
/// machine, plus the caller's own `dataset`.
///
/// The defaults agree with `TestLicensePayload`'s and `TestMachinePayload`'s ids,
/// so a proof, a licence file and a machine file built from defaults describe the
/// same licence and machine. Every field is overridable.
public struct TestProofPayload: Sendable, Equatable {
    public var accountId: String
    public var licenseId: String
    public var policyId: String
    public var productId: String
    public var licenseStatus: String
    /// The licence's expiry; `nil` writes JSON `null` (never expires).
    public var licenseExpiry: Date?
    public var suspended: Bool
    public var machineId: String
    public var fingerprint: String
    /// What the verifier asked the server to sign, typically a fresh nonce:
    /// compare it with `ProofV3Expectation.dataset`.
    public var dataset: JSONValue
    /// Issued-at, Unix seconds. Defaults to the current time.
    public var issuedAt: Int64
    /// The payload `v`. The SDK accepts only `3`; another value is for negative tests.
    public var version: Int
    /// The signing key's id. `nil` (the default) means the `kid` of the signing key.
    public var kid: String?

    public init(
        accountId: String = "01936f3e-0000-7000-8000-00000000a001",
        licenseId: String = "01936f3e-0000-7000-8000-00000000b001",
        policyId: String = "01936f3e-0000-7000-8000-00000000c001",
        productId: String = "01936f3e-0000-7000-8000-00000000d001",
        licenseStatus: String = "ACTIVE",
        licenseExpiry: Date? = nil,
        suspended: Bool = false,
        machineId: String = "01936f3e-0000-7000-8000-00000000e001",
        fingerprint: String = "test-fingerprint-0001",
        dataset: JSONValue = .object([:]),
        issuedAt: Int64 = Int64(Date().timeIntervalSince1970),
        version: Int = 3,
        kid: String? = nil
    ) {
        self.accountId = accountId
        self.licenseId = licenseId
        self.policyId = policyId
        self.productId = productId
        self.licenseStatus = licenseStatus
        self.licenseExpiry = licenseExpiry
        self.suspended = suspended
        self.machineId = machineId
        self.fingerprint = fingerprint
        self.dataset = dataset
        self.issuedAt = issuedAt
        self.version = version
        self.kid = kid
    }

    /// The JSON the proof signs, in the server's field order
    /// (`v, iat, kid, account, license, machine, dataset`).
    ///
    /// Written by hand, not through `JSONEncoder`: an encoder does not promise
    /// to keep members in declaration order, and the order is part of the wire
    /// contract. Only `dataset` is encoded generically, so its own member order
    /// is unspecified.
    public func json(signedBy signer: TestSigningKey) throws -> Data {
        let expiry = try licenseExpiry.map { try TestJSON.literal(TestJSON.rfc3339Millis($0)) } ?? "null"
        let json = "{\"v\":\(version),\"iat\":\(issuedAt),\"kid\":\(try TestJSON.literal(kid ?? signer.kid)),"
            + "\"account\":{\"id\":\(try TestJSON.literal(accountId))},"
            + "\"license\":{\"id\":\(try TestJSON.literal(licenseId)),"
            + "\"policy_id\":\(try TestJSON.literal(policyId)),"
            + "\"product_id\":\(try TestJSON.literal(productId)),"
            + "\"status\":\(try TestJSON.literal(licenseStatus)),\"expiry\":\(expiry),\"suspended\":\(suspended)},"
            + "\"machine\":{\"id\":\(try TestJSON.literal(machineId)),"
            + "\"fingerprint\":\(try TestJSON.literal(fingerprint))},"
            + "\"dataset\":\(try TestJSON.string(TestJSON.encode(dataset)))}"
        return Data(json.utf8)
    }
}

extension TestSigningKey {
    /// Builds a `v3.<payload>.<signature>` offline proof, as the server's
    /// `generateOfflineProof` returns it, for **tests only**.
    ///
    /// The signature covers the ASCII bytes of the middle (base64url) segment
    /// under the `tamga/offline-proof/v3` context.
    public func offlineProof(_ payload: TestProofPayload = TestProofPayload()) throws -> String {
        try offlineProof(rawPayload: payload.json(signedBy: self))
    }

    /// Builds a signed proof around JSON you supply, byte for byte.
    public func offlineProof(rawPayload: Data) throws -> String {
        let middle = Base64URL.encode(rawPayload)
        let signature = try sign(Data(middle.utf8), context: .offlineProof)
        return "v3.\(middle).\(Base64URL.encode(signature))"
    }
}
