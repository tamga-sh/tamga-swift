import Foundation
import Tamga

/// A minimal valid machine payload for `TestSigningKey.machineFile`, for
/// **tests only**.
///
/// Carries the fields the SDK's verifier requires (the machine `id`, the
/// `license_id` and `policy_id` it binds to, the `fingerprint`) and the signed
/// `meta` claims. Every field is overridable, `extraAttributes` adds or replaces
/// any other `attributes` member, and an optional field set to `nil` is omitted.
///
/// To pair a machine file with a licence file, give both the same `policyId` and
/// make `licenseId` the licence's `id`; the defaults already agree with
/// `TestLicensePayload`'s.
public struct TestMachinePayload: Sendable, Equatable {
    public var id: String
    public var licenseId: String?
    public var policyId: String?
    /// The machine fingerprint. For an encrypted file it is also the HKDF `info`
    /// the AES key is derived with, so the verifier must be given the same value.
    public var fingerprint: String
    public var name: String?
    public var platform: String?
    public var heartbeatStatus: String?
    /// Further `attributes` members, applied last (they win over the fields above).
    public var extraAttributes: [String: JSONValue]
    public var claims: TestFileClaims

    public init(
        id: String = "01936f3e-0000-7000-8000-00000000e001",
        licenseId: String? = "01936f3e-0000-7000-8000-00000000b001",
        policyId: String? = "01936f3e-0000-7000-8000-00000000c001",
        fingerprint: String = "test-fingerprint-0001",
        name: String? = nil,
        platform: String? = nil,
        heartbeatStatus: String? = "NOT_STARTED",
        extraAttributes: [String: JSONValue] = [:],
        claims: TestFileClaims = TestFileClaims()
    ) {
        self.id = id
        self.licenseId = licenseId
        self.policyId = policyId
        self.fingerprint = fingerprint
        self.name = name
        self.platform = platform
        self.heartbeatStatus = heartbeatStatus
        self.extraAttributes = extraAttributes
        self.claims = claims
    }

    /// The JSON the signature will cover, for a file signed by `signer`.
    public func json(signedBy signer: TestSigningKey) throws -> Data {
        var attributes: [String: JSONValue] = ["fingerprint": .string(fingerprint)]
        let optional: [(String, String?)] = [
            ("license_id", licenseId), ("policy_id", policyId), ("name", name),
            ("platform", platform), ("heartbeat_status", heartbeatStatus)
        ]
        for (member, value) in optional {
            if let value { attributes[member] = .string(value) }
        }
        attributes.merge(extraAttributes) { _, extra in extra }
        return try TestJSON.encode(TestFileDocument(
            data: TestFileResource(id: id, type: "machines", attributes: attributes),
            meta: TestFileMeta(
                iat: claims.issuedAt, exp: claims.expiresAt, jti: claims.jti,
                kid: claims.kid ?? signer.kid)))
    }
}
