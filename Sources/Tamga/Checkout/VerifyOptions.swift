import Foundation

/// What a caller requires of a verified `.lic` file beyond "the signature is
/// good". Every field is a statement about the app's own deployment, which the
/// file cannot know, so none of them can be defaulted to something safe except
/// `enforceLicenseState`.
///
/// One account has one signing-key set shared by all of its products, so a file
/// signed for product A verifies in product B unless the app says which product
/// it is. Set `expectedProductId`.
public struct LicenseVerifyOptions: Equatable, Sendable {
    /// The product this app is. A file for another product throws
    /// `TamgaCheckoutError.productMismatch`.
    public var expectedProductId: String?
    /// The policies this app accepts. A file whose policy is not in the set
    /// throws `TamgaCheckoutError.policyMismatch`.
    public var expectedPolicyIds: Set<String>?
    /// Refuse a plain (unencrypted) file with `.encryptionRequired`. Set this to
    /// `true`: a plain file is readable and replaceable by anyone holding the
    /// public key, and an older server may hand plain files to licence holders.
    public var requireEncrypted: Bool
    /// Refuse a file with no `exp` claim with `.expiryRequired`. Set this to
    /// `true`: a file without `exp` never lapses.
    public var requireExpiry: Bool
    /// Enforce the signed licence state: `suspended` throws
    /// `.licenseSuspended`, and an `expiry` more than 60 seconds in the past
    /// throws `.licenseExpired`. On by default. Both errors carry the verified
    /// licence, so an app with a grace period can catch them and keep reading
    /// the signed limits.
    public var enforceLicenseState: Bool
    /// Entitlement codes that must all be present in the signed `entitlements`.
    /// A missing code throws `.entitlementsMissing`; a file with no
    /// `entitlements` field at all throws `.entitlementsUnavailable`.
    public var requiredEntitlements: [String]?
    /// The clock for every time check, as unix seconds. `nil` reads the system
    /// clock, which an offline user controls: pass a server-supplied or
    /// otherwise trusted time wherever you have one. An explicit `now:`
    /// argument on a method takes precedence.
    public var now: Int64?

    public init(
        expectedProductId: String? = nil,
        expectedPolicyIds: Set<String>? = nil,
        requireEncrypted: Bool = false,
        requireExpiry: Bool = false,
        enforceLicenseState: Bool = true,
        requiredEntitlements: [String]? = nil,
        now: Int64? = nil
    ) {
        self.now = now
        self.expectedProductId = expectedProductId
        self.expectedPolicyIds = expectedPolicyIds
        self.requireEncrypted = requireEncrypted
        self.requireExpiry = requireExpiry
        self.enforceLicenseState = enforceLicenseState
        self.requiredEntitlements = requiredEntitlements
    }
}

/// What a caller requires of a verified `.machine` file.
public struct MachineVerifyOptions: Equatable, Sendable {
    /// Refuse a plain file with `.encryptionRequired`.
    public var requireEncrypted: Bool
    /// Refuse a file with no `exp` claim with `.expiryRequired`.
    public var requireExpiry: Bool
    /// The licence the machine file must belong to (`.licenseMismatch`).
    public var expectedLicenseId: String?
    /// The policies accepted (`.policyMismatch`).
    public var expectedPolicyIds: Set<String>?
    /// The clock for every time check, as unix seconds; `nil` is the system clock.
    public var now: Int64?

    public init(
        requireEncrypted: Bool = false,
        requireExpiry: Bool = false,
        expectedLicenseId: String? = nil,
        expectedPolicyIds: Set<String>? = nil,
        now: Int64? = nil
    ) {
        self.now = now
        self.requireEncrypted = requireEncrypted
        self.requireExpiry = requireExpiry
        self.expectedLicenseId = expectedLicenseId
        self.expectedPolicyIds = expectedPolicyIds
    }
}

/// Comparisons whose timing must not depend on where two secrets first differ.
enum ConstantTime {
    static func equals(_ lhs: String, _ rhs: String) -> Bool {
        let left = Array(lhs.utf8)
        let right = Array(rhs.utf8)
        var difference = left.count ^ right.count
        for index in 0..<max(left.count, right.count) {
            let leftByte = index < left.count ? Int(left[index]) : 0
            let rightByte = index < right.count ? Int(right[index]) : 0
            difference |= leftByte ^ rightByte
        }
        return difference == 0
    }
}

/// The checks `LicenseFile` and `MachineFile` share, kept in one place so the
/// two cannot drift apart on the clock rules.
enum OfflineChecks {
    /// The latest clock accepted: 9999-12-31T23:59:59Z. Bounding the clock on
    /// both sides keeps every `now ± skew` comparison free of overflow.
    static let latestClock: Int64 = 253_402_300_799

    /// Refuses a clock before the epoch or past `latestClock`.
    static func validateClock(_ now: Int64) throws {
        guard (0...latestClock).contains(now) else {
            throw TamgaCheckoutError.invalidArgument(
                "The verification clock \(now) is not between 0 and \(latestClock) unix seconds.")
        }
    }

    /// Applies the file `exp` and `iat` rules.
    static func checkTimes(claims: LicenseFileClaims, now: Int64, requireExpiry: Bool) throws {
        try validateClock(now)
        let skew = LicenseFile.clockSkewToleranceSeconds
        // The signature proves the file is authentic. It does not prove it is
        // still valid -- that is this check, and skipping it is what made v1
        // files permanent.
        if let exp = claims.exp, now - skew > exp {
            throw TamgaCheckoutError.expired(exp)
        }
        if requireExpiry && claims.exp == nil {
            throw TamgaCheckoutError.expiryRequired
        }
        if claims.iat > now + skew {
            throw TamgaCheckoutError.fileNotYetValid(iat: claims.iat)
        }
    }

    /// Step 6: product and policy. The errors carry only the two ids, never the
    /// verified licence or claims.
    static func checkBinding(_ license: License, options: LicenseVerifyOptions) throws {
        if let expected = options.expectedProductId, license.productId != expected {
            throw TamgaCheckoutError.productMismatch(
                expected: expected, actual: license.productId ?? "")
        }
        if let accepted = options.expectedPolicyIds {
            guard let policy = license.policyId, accepted.contains(policy) else {
                throw TamgaCheckoutError.policyMismatch(
                    expected: accepted.sorted(), actual: license.policyId)
            }
        }
    }

    /// Steps 8 and 9: licence state, then entitlements. A signed entitlement
    /// code matches only byte for byte: no case folding, no trimming. The online
    /// server matches `scope.entitlements` case-insensitively; an offline check
    /// must not inherit that.
    static func checkState(
        _ license: License, claims: LicenseFileClaims, now: Int64, options: LicenseVerifyOptions
    ) throws {
        if options.enforceLicenseState {
            if license.suspended {
                throw TamgaCheckoutError.licenseSuspended(license, claims)
            }
            if let expiry = license.expiry,
               expiry.timeIntervalSince1970 + Double(LicenseFile.clockSkewToleranceSeconds) < Double(now) {
                throw TamgaCheckoutError.licenseExpired(license, claims)
            }
        }
        if let required = options.requiredEntitlements, !required.isEmpty {
            guard let held = license.entitlements else {
                throw TamgaCheckoutError.entitlementsUnavailable
            }
            let missing = required.filter { !held.contains($0) }
            if !missing.isEmpty {
                throw TamgaCheckoutError.entitlementsMissing(missing)
            }
        }
    }
}

extension LicenseVerifyOptions {
    var resolvedNow: Int64 { now ?? Int64(Date().timeIntervalSince1970) }
}

extension MachineVerifyOptions {
    var resolvedNow: Int64 { now ?? Int64(Date().timeIntervalSince1970) }
}

/// A licence file that verified under a single public key.
public struct VerifiedLicense: Sendable {
    public let license: License
    public let claims: LicenseFileClaims
    /// The JSON the signature covers, byte for byte.
    public let rawPayload: Data
}

/// A machine file that verified under a single public key.
public struct VerifiedMachine: Sendable {
    public let machine: Machine
    public let claims: LicenseFileClaims
    /// The JSON the signature covers, byte for byte.
    public let rawPayload: Data
}

/// The two secrets an offline verification is bound to.
public struct OfflineCredentials: Sendable {
    /// The licence key: the AES key source for an encrypted file, and the value a
    /// plain `.lic` is compared with.
    public let licenseKey: String
    /// This machine's fingerprint: the HKDF `info` for an encrypted machine file,
    /// and the value a plain `.machine` is compared with.
    public let fingerprint: String

    public init(licenseKey: String, fingerprint: String) {
        self.licenseKey = licenseKey
        self.fingerprint = fingerprint
    }
}

// Both values are secrets: no textual form (print, logs, the debugger) carries them.
extension OfflineCredentials: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "OfflineCredentials(<redacted>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [], displayStyle: .struct) }
}
