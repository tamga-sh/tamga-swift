import Foundation

/// Where this machine is in the offline flow.
public enum OfflineState: String, Sendable, Equatable {
    /// Nothing has been requested or installed.
    case none
    /// A request waits for its bundle and nothing is installed.
    case pending
    /// A bundle is installed (a renewal may also be pending).
    case installed
    /// The installed bundle was deactivated here and nothing replaced it; the receipt has to
    /// reach the server for the seat to come free.
    case tombstoned
}

/// The result of `OfflineActivator.status()`.
public struct OfflineStatus: Sendable, Equatable {
    public let state: OfflineState
    /// The kind of the waiting request, `nil` when none waits.
    public let pendingKind: OfflineRequestKind?
    /// The installed bundle's expiry in Unix seconds, `nil` when it has none or nothing is
    /// installed.
    public let expiresAt: Int64?
    /// A deactivation receipt has not been cleared yet (`pendingReceipts()` shows them again).
    /// Reported separately from `state`: a device that activated again after deactivating is
    /// `installed` with a receipt still outstanding.
    public let receiptOutstanding: Bool
}

/// One deactivation receipt that has not been delivered yet.
public struct OfflineReceipt: Sendable, Equatable {
    /// The receipt to carry to the offline activation page.
    public let request: OfflineRequest
    /// The id of the bundle the receipt released; it keys `clearDeactivationReceipt(jti:)`.
    public let jti: String
    public let licenseId: String
    public let machineId: String
    /// When this receipt request was made, in Unix seconds. A receipt older than seven days is
    /// made again (fresh nonce and time, same bundle) whenever it is shown, because the server
    /// refuses requests older than 30 days.
    public let createdAt: Int64
}

/// The envelope data of a verified bundle.
public struct OfflineBundleInfo: Sendable, Equatable {
    /// `.activate` or `.renew`.
    public let kind: OfflineRequestKind
    /// The bundle's unique id.
    public let jti: String
    /// The `kid` the bundle names. Informational: the signature was checked against the whole
    /// compiled-in key set.
    public let keyId: String?
    public let licenseId: String
    public let machineId: String
    /// The bundle's `iat` and `exp` in Unix seconds; `expiresAt` is `nil` when the files never
    /// expire.
    public let issuedAt: Int64
    public let expiresAt: Int64?
}

/// An installed offline activation that passed every check.
public struct VerifiedOffline: Sendable {
    public let license: VerifiedLicenseFile
    public let machine: VerifiedMachineFile
    public let bundle: OfflineBundleInfo
}
