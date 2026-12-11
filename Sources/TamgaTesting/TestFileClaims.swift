import Foundation

/// The claims a signed `.lic` or `.machine` file carries inside its signed
/// bytes (`meta`), for **tests only**.
///
/// Every field can be overridden. The defaults describe a file issued just now,
/// with no expiry, so it verifies against the system clock; set `expiresAt` to
/// test expiry, or `issuedAt` to test a file from the past or the future.
public struct TestFileClaims: Sendable, Equatable {
    /// Issued-at, Unix seconds. Defaults to the current time.
    public var issuedAt: Int64
    /// Expiry, Unix seconds. `nil` (the default) is a file that never expires,
    /// as a checkout made without a `ttl` is.
    public var expiresAt: Int64?
    /// The unique id of this checkout. Defaults to a fresh UUID.
    public var jti: String
    /// The signing key's id. `nil` (the default) means the `kid` of the key that
    /// signs the file; set it to build a file whose claim names another key.
    public var kid: String?

    public init(
        issuedAt: Int64 = Int64(Date().timeIntervalSince1970),
        expiresAt: Int64? = nil,
        jti: String = UUID().uuidString.lowercased(),
        kid: String? = nil
    ) {
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.jti = jti
        self.kid = kid
    }
}
