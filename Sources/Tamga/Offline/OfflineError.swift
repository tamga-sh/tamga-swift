import Foundation

/// Why an offline-activation step failed.
///
/// Every case but `stateBackend` has a cross-SDK name (`code`) that never travels on the wire.
/// No local failure uses the server's own wire code `OFFLINE_REQUEST_INVALID`. The licence- and
/// machine-file checks a bundle goes through are **not** wrapped: `importBundle` and
/// `verifyInstalled` throw the existing `TamgaCheckoutError` for those (`.expired`,
/// `.productMismatch`, `.fingerprintMismatch`, `.fileNotYetValid`, `.licenseSuspended`, ...),
/// exactly as the file verifiers do.
public enum TamgaOfflineError: Error, Equatable, Sendable {
    /// `OFFLINE_BUNDLE_INVALID`: the bundle is not a genuine bundle for this build. Its format,
    /// `alg`, signature, signing key and payload shape all land here, with one fixed message, so
    /// nothing about an unauthenticated file can be probed.
    case bundleInvalid
    /// `OFFLINE_NO_PENDING_REQUEST`: no request is waiting for a bundle. Also what a second
    /// import of an already-imported bundle returns.
    case noPendingRequest
    /// `OFFLINE_NONCE_MISMATCH`: the bundle answers another request than the pending one.
    case nonceMismatch
    /// `OFFLINE_BUNDLE_OUTDATED`: a renewal that is not newer than the installed bundle, or that
    /// is for another licence or machine.
    case bundleOutdated
    /// `OFFLINE_BUNDLE_REVOKED`: the bundle was handed back on this device by a deactivation
    /// receipt.
    case bundleRevoked
    /// `OFFLINE_ALREADY_INSTALLED`: an activation was asked for while a bundle is installed.
    /// Renew or deactivate it first, so a seat is never silently stranded.
    case alreadyInstalled
    /// `OFFLINE_RECEIPT_LIMIT`: sixteen deactivation receipts are already waiting to be carried
    /// to the page. The installed bundle was left alone; clear one first.
    case receiptLimit
    /// `CLOCK_ROLLBACK`: the system clock is behind the highest time this device has seen by
    /// more than the rollback tolerance. The application decides what to do; nothing verifies
    /// meanwhile. Importing a fresh bundle (a renewal) is the recovery from a clock that was set
    /// too far forward once.
    case clockRollback(systemNow: Int64, highWater: Int64)
    /// `STATE_TAMPERED`: the sealed state record does not open, is malformed, or is not a plain
    /// file of a sane size. `createRequest(.activate, ...)` recovers from it by starting over.
    case stateTampered
    /// `STATE_MISSING`: nothing the call needs is stored (no installed bundle to verify, renew
    /// or deactivate, no receipt to show). Recovery is a new activation request.
    case stateMissing
    /// `OFFLINE_REQUEST_TOO_LARGE`: the request would exceed the 1536-byte limit of the `tor1`
    /// format.
    case requestTooLarge(bytes: Int)
    /// `OFFLINE_CONFIG_INVALID`: the configuration, an option or a request input is not
    /// acceptable. Names the problem, never a value.
    case invalidConfiguration(String)
    /// The state backend failed to read or write. Names the problem, never the stored bytes.
    case stateBackend(String)

    /// The cross-SDK error name, for the cases that have one.
    public var code: String? {
        switch self {
        case .bundleInvalid: return "OFFLINE_BUNDLE_INVALID"
        case .noPendingRequest: return "OFFLINE_NO_PENDING_REQUEST"
        case .nonceMismatch: return "OFFLINE_NONCE_MISMATCH"
        case .bundleOutdated: return "OFFLINE_BUNDLE_OUTDATED"
        case .bundleRevoked: return "OFFLINE_BUNDLE_REVOKED"
        case .alreadyInstalled: return "OFFLINE_ALREADY_INSTALLED"
        case .receiptLimit: return "OFFLINE_RECEIPT_LIMIT"
        case .clockRollback: return "CLOCK_ROLLBACK"
        case .stateTampered: return "STATE_TAMPERED"
        case .stateMissing: return "STATE_MISSING"
        case .requestTooLarge: return "OFFLINE_REQUEST_TOO_LARGE"
        case .invalidConfiguration: return "OFFLINE_CONFIG_INVALID"
        case .stateBackend: return nil
        }
    }
}

extension TamgaOfflineError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .bundleInvalid:
            return "OFFLINE_BUNDLE_INVALID: not a valid offline bundle."
        case .noPendingRequest:
            return "OFFLINE_NO_PENDING_REQUEST: no offline request is waiting for a bundle."
        case .nonceMismatch:
            return "OFFLINE_NONCE_MISMATCH: the bundle does not answer the pending request."
        case .bundleOutdated:
            return "OFFLINE_BUNDLE_OUTDATED: the bundle is not a newer one for the installed licence and machine."
        case .bundleRevoked:
            return "OFFLINE_BUNDLE_REVOKED: the bundle was deactivated on this device."
        case .alreadyInstalled:
            return "OFFLINE_ALREADY_INSTALLED: a bundle is already installed; renew or deactivate it first."
        case .receiptLimit:
            return "OFFLINE_RECEIPT_LIMIT: too many undelivered deactivation receipts; clear one first."
        case .clockRollback(let systemNow, let highWater):
            return "CLOCK_ROLLBACK: the system clock reads \(systemNow), an earlier run saw \(highWater)."
        case .stateTampered:
            return "STATE_TAMPERED: the offline state record is damaged or was altered."
        case .stateMissing:
            return "STATE_MISSING: there is no offline activation on this device."
        case .requestTooLarge(let bytes):
            return "OFFLINE_REQUEST_TOO_LARGE: the offline request is \(bytes) bytes; the limit is 1536."
        case .invalidConfiguration(let reason):
            return "OFFLINE_CONFIG_INVALID: invalid offline activation input: \(reason)."
        case .stateBackend(let reason):
            return "The offline state backend failed: \(reason)."
        }
    }
}
