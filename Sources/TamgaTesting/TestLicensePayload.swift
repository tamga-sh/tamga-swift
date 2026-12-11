import Foundation
import Tamga

/// A minimal valid licence payload for `TestSigningKey.licenseFile`, for
/// **tests only**.
///
/// Carries the fields the SDK's verifier requires (ids, `product_id`,
/// `policy_id`, the licence key, `scheme`, `suspended`) and the signed `meta`
/// claims. Every field is overridable, and `extraAttributes` adds or replaces
/// any other `attributes` member, so a test can build exactly the licence it
/// needs. Setting an optional field to `nil` omits it from the JSON, which is how
/// to build a payload the verifier must refuse.
///
/// The defaults are fixed placeholders, not real identifiers.
public struct TestLicensePayload: Sendable, Equatable {
    public var id: String
    /// The licence key. It is the key an encrypted file's AES key is derived
    /// from, and the one a plain file's verifier compares with the key it holds.
    public var key: String?
    public var productId: String?
    public var policyId: String?
    public var name: String?
    public var status: String?
    public var suspended: Bool
    /// The licence's own expiry, as a date. `nil` is no expiry. Distinct from
    /// `claims.expiresAt`, which is the file's.
    public var expiry: Date?
    /// The entitlement codes the licence holds; `nil` omits the member.
    public var entitlements: [String]?
    /// The signing scheme; `ML_DSA_87_SIGN` is the only value the SDK accepts.
    public var scheme: String?
    /// Further `attributes` members, applied last (they win over the fields above).
    public var extraAttributes: [String: JSONValue]
    public var claims: TestFileClaims

    public init(
        id: String = "01936f3e-0000-7000-8000-00000000b001",
        key: String? = "TEST-LICENSE-KEY",
        productId: String? = "01936f3e-0000-7000-8000-00000000d001",
        policyId: String? = "01936f3e-0000-7000-8000-00000000c001",
        name: String? = nil,
        status: String? = "ACTIVE",
        suspended: Bool = false,
        expiry: Date? = nil,
        entitlements: [String]? = nil,
        scheme: String? = "ML_DSA_87_SIGN",
        extraAttributes: [String: JSONValue] = [:],
        claims: TestFileClaims = TestFileClaims()
    ) {
        self.id = id
        self.key = key
        self.productId = productId
        self.policyId = policyId
        self.name = name
        self.status = status
        self.suspended = suspended
        self.expiry = expiry
        self.entitlements = entitlements
        self.scheme = scheme
        self.extraAttributes = extraAttributes
        self.claims = claims
    }

    /// The JSON the signature will cover, for a file signed by `signer` (whose
    /// `kid` fills the claims unless `claims.kid` overrides it).
    ///
    /// Public so a test can start from it, edit the JSON, and sign the result
    /// with `TestSigningKey.licenseFile(rawPayload:encryptedWithLicenseKey:)`.
    public func json(signedBy signer: TestSigningKey) throws -> Data {
        var attributes: [String: JSONValue] = ["suspended": .bool(suspended)]
        let optional: [(String, String?)] = [
            ("key", key), ("product_id", productId), ("policy_id", policyId), ("name", name),
            ("status", status), ("scheme", scheme)
        ]
        for (member, value) in optional {
            if let value { attributes[member] = .string(value) }
        }
        if let expiry { attributes["expiry"] = .string(TestJSON.rfc3339Millis(expiry)) }
        if let entitlements { attributes["entitlements"] = .array(entitlements.map(JSONValue.string)) }
        attributes.merge(extraAttributes) { _, extra in extra }
        return try TestJSON.encode(TestFileDocument(
            data: TestFileResource(id: id, type: "licenses", attributes: attributes),
            meta: TestFileMeta(
                iat: claims.issuedAt, exp: claims.expiresAt, jti: claims.jti,
                kid: claims.kid ?? signer.kid)))
    }
}
