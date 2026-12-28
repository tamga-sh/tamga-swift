import Foundation

/// The license validation result code returned as `meta.code` by all three
/// validation endpoints.
///
/// `code` is stable and is what callers should switch on. The sibling `detail`
/// field is human-readable text whose wording may change between server
/// versions -- never match on it.
///
/// All 24 wire values are modeled (`CLONE_DETECTED` as the `cloneDetected` constant), but **only 19 are
/// reachable**; `isReachable` reports which. Do not
/// build product behaviour on an unreachable one. An unrecognized value decodes
/// to `.unknown` rather than failing, so a server-side addition can never break
/// a released SDK.
public enum ValidationCode: Equatable, Sendable {
    /// All checks passed. Reachable.
    case valid
    /// `license.suspended` is true. Reachable.
    case suspended
    /// The license expiry is in the past. Reachable.
    case expired
    /// Check-in is required and the window elapsed. Reachable.
    case overdue
    /// `scope.product` was set and did not match. Reachable.
    case productScopeMismatch
    /// `scope.policy` was set and did not match. Reachable.
    case policyScopeMismatch
    /// `scope.user` was set and did not match. Reachable.
    case userScopeMismatch
    /// `scope.environment` was set and did not match. Reachable.
    case environmentScopeMismatch
    /// Machine count exceeded the policy limit, as adjusted by the overage
    /// strategy. Reachable.
    case tooManyMachines
    /// Core count exceeded `policy.max_cores`. Reachable.
    case tooManyCores
    /// Memory exceeded `policy.max_memory`. Reachable.
    case tooMuchMemory
    /// Disk exceeded `policy.max_disk`. Reachable.
    case tooMuchDisk
    /// Process count exceeded `policy.max_processes`. Reachable.
    case tooManyProcesses

    /// Unreachable: the handler returns a bare HTTP 404 rather than emitting
    /// this code.
    case notFound
    /// Unreachable: declared in the server's enum, never emitted.
    case banned
    /// Reachable. `scope.entitlements` was set and the licence does not hold
    /// every code in it. Codes are compared case-insensitively after
    /// de-duplication, and both directly attached and policy-inherited
    /// entitlements satisfy the check.
    case entitlementsMissing
    /// Reachable since the API patch: users over policy.max_users, from all
    /// three validate endpoints. Not an over-limit code.
    case tooManyUsers
    /// Reachable since the API patch: scope.fingerprint matched a machine
    /// whose last ping is outside the window, under policy.require_heartbeat.
    /// Never emitted by a ping.
    case heartbeatDead
    /// Reachable since the API patch: scope.fingerprint matched a machine
    /// that has never pinged, under policy.require_heartbeat.
    case heartbeatNotStarted
    /// Reachable. `scope.fingerprint` was set and matched no machine on the
    /// licence. Heartbeat status is not considered.
    case fingerprintScopeMismatch
    /// Unreachable: declared in the server's enum, never emitted.
    case componentsScopeMismatch
    /// Unreachable: sending `scope.checksum` now fails the whole call with
    /// `422 SCOPE_NOT_SUPPORTED` instead, so this verdict is never reached.
    case checksumScopeMismatch
    /// Unreachable: sending `scope.version` now fails the whole call with
    /// `422 SCOPE_NOT_SUPPORTED` instead, so this verdict is never reached.
    case versionScopeMismatch

    /// A code this SDK release does not recognize, carrying the raw wire value.
    case unknown(String)

    /// `CLONE_DETECTED`: answered by a fingerprint-scoped validation of a cloned machine, under a
    /// policy with `clone_response: RESTRICT`, once the grace period has passed.
    /// A constant rather than a case, so that adding it breaks no exhaustive `switch`; compare
    /// with `==`.
    public static let cloneDetected = ValidationCode.unknown("CLONE_DETECTED")

    /// Every case with a fixed wire value, in the server's own order.
    static let knownValues: [(ValidationCode, String)] = [
        (.valid, "VALID"),
        (.suspended, "SUSPENDED"),
        (.expired, "EXPIRED"),
        (.overdue, "OVERDUE"),
        (.productScopeMismatch, "PRODUCT_SCOPE_MISMATCH"),
        (.policyScopeMismatch, "POLICY_SCOPE_MISMATCH"),
        (.userScopeMismatch, "USER_SCOPE_MISMATCH"),
        (.environmentScopeMismatch, "ENVIRONMENT_SCOPE_MISMATCH"),
        (.tooManyMachines, "TOO_MANY_MACHINES"),
        (.tooManyCores, "TOO_MANY_CORES"),
        (.tooMuchMemory, "TOO_MUCH_MEMORY"),
        (.tooMuchDisk, "TOO_MUCH_DISK"),
        (.tooManyProcesses, "TOO_MANY_PROCESSES"),
        (.notFound, "NOT_FOUND"),
        (.banned, "BANNED"),
        (.entitlementsMissing, "ENTITLEMENTS_MISSING"),
        (.tooManyUsers, "TOO_MANY_USERS"),
        (.heartbeatDead, "HEARTBEAT_DEAD"),
        (.heartbeatNotStarted, "HEARTBEAT_NOT_STARTED"),
        (.fingerprintScopeMismatch, "FINGERPRINT_SCOPE_MISMATCH"),
        (.componentsScopeMismatch, "COMPONENTS_SCOPE_MISMATCH"),
        (.checksumScopeMismatch, "CHECKSUM_SCOPE_MISMATCH"),
        (.versionScopeMismatch, "VERSION_SCOPE_MISMATCH")
    ]

    /// Maps a raw wire string, falling back to `.unknown` for anything
    /// unrecognized.
    public init(wireValue: String?) {
        guard let wireValue else {
            self = .unknown("")
            return
        }
        self = Self.knownValues.first { $0.1 == wireValue }?.0 ?? .unknown(wireValue)
    }

    /// This code's wire string.
    public var wireValue: String {
        if case .unknown(let raw) = self {
            return raw
        }
        return Self.knownValues.first { $0.0 == self }?.1 ?? ""
    }

    /// Whether the server can actually emit this code today. Useful for
    /// diagnostics; product logic should switch on the case itself.
    public var isReachable: Bool {
        switch self {
        case .valid, .suspended, .expired, .overdue,
             .productScopeMismatch, .policyScopeMismatch, .userScopeMismatch,
             .environmentScopeMismatch, .tooManyMachines, .tooManyCores,
             .tooMuchMemory, .tooMuchDisk, .tooManyProcesses,
             .entitlementsMissing, .fingerprintScopeMismatch,
             .tooManyUsers, .heartbeatDead, .heartbeatNotStarted:
            return true
        default:
            return self == Self.cloneDetected
        }
    }

    /// Whether this code means a policy limit was exceeded, which is the set
    /// that triggers `TamgaClient.activateMachine`'s rollback.
    ///
    /// The create endpoints name the same five limits differently -- see
    /// `TamgaAPIErrorCode.limitValidationCodes`, which maps those onto these.
    public var isOverLimit: Bool {
        switch self {
        case .tooManyMachines, .tooManyCores, .tooMuchMemory, .tooMuchDisk, .tooManyProcesses:
            return true
        default:
            return false
        }
    }
}

/// The `{ts, valid, detail, code}` object returned alongside a license resource
/// by validate-by-key and validate-by-id, and returned as the *entire flat
/// body* of quick-validate.
public struct ValidationMeta: Equatable, Sendable {
    /// The server timestamp at which validation ran.
    public let ts: Date?
    /// Whether the license passed validation.
    public let valid: Bool
    /// Human-readable detail. Never match on this -- match on `code`.
    public let detail: String?
    /// The stable validation result code.
    public let code: ValidationCode
}

/// The wire shape of a validation meta block, decoded then flattened.
extension ValidationMeta {
    /// Whether this verdict lets an activation stand. `VALID` does, and so does
    /// `HEARTBEAT_NOT_STARTED`: a machine created a moment ago cannot have sent
    /// its first heartbeat, so rolling back on it would fail every activation
    /// under a policy that requires heartbeats.
    var clearsActivation: Bool {
        (valid && code == .valid) || code == .heartbeatNotStarted
    }
}

struct ValidationMetaWire: Decodable {
    let ts: Date?
    let valid: Bool?
    let detail: String?
    let code: String?

    var flattened: ValidationMeta {
        ValidationMeta(ts: ts, valid: valid ?? false, detail: detail,
                       code: ValidationCode(wireValue: code))
    }
}
