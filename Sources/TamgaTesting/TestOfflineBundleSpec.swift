import Foundation
import Tamga

/// Describes a `.tamga` offline activation bundle, the file the server mints in answer to a
/// `tor1` request, for **tests only**.
///
/// Hand it the request text and `TestSigningKey.offlineBundle(_:)` answers it: the ids,
/// fingerprint, nonce and digest are read from the request, so the bundle imports into the
/// activator that built that request. Every other field is an override for a test that wants a
/// bundle that is wrong in exactly one way. The defaults are a valid activation: an encrypted
/// licence file and machine file under `TestLicensePayload`'s default key, valid for 30 days.
public struct TestOfflineBundleSpec: Sendable {
    /// The `tor1` request being answered. When `nil`, set `requestNonce` and `requestDigest`.
    public var request: String?
    /// `activate` (the default) or `renew`; read from the request when it names one.
    public var kind: String?
    /// Override what the request says (and, failing that, the placeholder defaults).
    public var accountId: String?
    public var productId: String?
    public var licenseId: String?
    public var machineId: String?
    public var fingerprint: String?
    /// Override what is derived from `request`.
    public var requestNonce: String?
    public var requestDigest: String?
    /// The licence key that encrypts the two files. Defaults to `TestLicensePayload`'s key.
    public var licenseKey: String
    /// Overrides the envelope `alg` (`base64+ml-dsa-87`).
    public var alg: String?
    /// The bundle's own `iat`, `jti`, `kid` and its `exp`, which is also the lifetime of both
    /// inner files unless `customizeLicense` or `customizeMachine` change theirs.
    public var claims: TestFileClaims
    /// Builds the inner files unencrypted, to test that a verifier refuses them.
    public var plainFiles: Bool
    /// Edits the licence or machine payload after the ids above are applied; setting a different
    /// id here builds a bundle whose files disagree with its envelope.
    public var customizeLicense: (@Sendable (inout TestLicensePayload) -> Void)?
    public var customizeMachine: (@Sendable (inout TestMachinePayload) -> Void)?

    public static let defaultAccountId = "01936f3e-0000-7000-8000-00000000a001"
    /// How long a default bundle lives, in seconds.
    public static let defaultTTL: Int64 = 30 * 24 * 3600

    public init(
        request: String? = nil,
        kind: String? = nil,
        accountId: String? = nil,
        productId: String? = nil,
        licenseId: String? = nil,
        machineId: String? = nil,
        fingerprint: String? = nil,
        requestNonce: String? = nil,
        requestDigest: String? = nil,
        licenseKey: String = TestLicensePayload().key ?? "TEST-LICENSE-KEY",
        alg: String? = nil,
        claims: TestFileClaims = TestFileClaims(
            expiresAt: Int64(Date().timeIntervalSince1970) + TestOfflineBundleSpec.defaultTTL),
        plainFiles: Bool = false,
        customizeLicense: (@Sendable (inout TestLicensePayload) -> Void)? = nil,
        customizeMachine: (@Sendable (inout TestMachinePayload) -> Void)? = nil
    ) {
        self.request = request
        self.kind = kind
        self.accountId = accountId
        self.productId = productId
        self.licenseId = licenseId
        self.machineId = machineId
        self.fingerprint = fingerprint
        self.requestNonce = requestNonce
        self.requestDigest = requestDigest
        self.licenseKey = licenseKey
        self.alg = alg
        self.claims = claims
        self.plainFiles = plainFiles
        self.customizeLicense = customizeLicense
        self.customizeMachine = customizeMachine
    }
}
