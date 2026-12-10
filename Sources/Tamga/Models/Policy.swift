import Foundation

/// The signing scheme recorded on a policy or licence.
///
/// ML-DSA-87 is the only scheme the server produces and accepts, so a `null`
/// scheme and `ML_DSA_87_SIGN` mean the same thing. Anything else
/// (`ED25519_SIGN`, `ECDSA_P256_SIGN`, `ECDSA_P384_SIGN`, `RSA_2048_*`, a value a
/// newer server invents) is kept verbatim as `.unknown`, so reading a policy or
/// licence never throws and never mistakes an unrecognised scheme for the unset
/// one. Offline verification refuses `.unknown` with
/// `TamgaCheckoutError.schemeNotSupported`.
public enum LicenseScheme: RawRepresentable, Hashable, Sendable {
    /// No scheme set; the server treats it as `ML_DSA_87_SIGN`.
    case none
    /// Wire value `ML_DSA_87_SIGN`.
    case mlDsa87Sign
    /// Any other wire value, unmodified. Never produced for an empty string.
    case unknown(String)

    /// Wire value for `.mlDsa87Sign`.
    public static let mlDsa87SignWireValue = "ML_DSA_87_SIGN"

    /// Always succeeds: an unrecognised string becomes `.unknown`.
    public init?(rawValue: String) { self.init(wireValue: rawValue) }

    /// A missing or empty value is `.none`; an unrecognised one is `.unknown`.
    public init(wireValue: String?) {
        switch wireValue ?? "" {
        case "":
            self = .none
        case Self.mlDsa87SignWireValue:
            self = .mlDsa87Sign
        case let other:
            self = .unknown(other)
        }
    }

    public var rawValue: String {
        switch self {
        case .none: return ""
        case .mlDsa87Sign: return Self.mlDsa87SignWireValue
        case .unknown(let value): return value
        }
    }

    /// Whether offline verification can proceed for this scheme.
    var isSupported: Bool {
        if case .unknown = self { return false }
        return true
    }
}

/// How far past a numeric limit a license may go before validation fails.
///
/// Applies to machines, cores, memory, disk and processes.
public enum OverageStrategy: Equatable, Sendable {
    /// Enforces the limit strictly: `count <= max`.
    case noOverage
    /// Allows up to 125% of the limit.
    case allow125x
    /// Allows up to 150% of the limit.
    case allow15x
    /// Allows up to 200% of the limit.
    case allow2x
    /// Skips limit enforcement entirely.
    case alwaysAllow

    static let knownValues: [(OverageStrategy, String)] = [
        (.noOverage, "NO_OVERAGE"),
        (.allow125x, "ALLOW_1_25X_OVERAGE"),
        (.allow15x, "ALLOW_1_5X_OVERAGE"),
        (.allow2x, "ALLOW_2X_OVERAGE"),
        (.alwaysAllow, "ALWAYS_ALLOW_OVERAGE")
    ]

    /// Maps a wire string, falling back to `.noOverage`.
    ///
    /// That fallback is what handles the real-world policy-create default
    /// `"DENY_ACCESS"` -- a string that is not a variant at all, and which the
    /// server itself treats as no overage. Read literally it looks maximally
    /// restrictive and means the opposite.
    public init(wireValue: String?) {
        guard let wireValue else {
            self = .noOverage
            return
        }
        self = Self.knownValues.first { $0.1 == wireValue }?.0 ?? .noOverage
    }

    /// Whether `count` is permitted against `max` under this strategy,
    /// mirroring the server's own floating-point comparison so a client-side
    /// pre-check reaches the identical verdict.
    public func allows(count: Int64, max: Int64) -> Bool {
        switch self {
        case .alwaysAllow:
            return true
        case .noOverage:
            return count <= max
        case .allow125x:
            return Double(count) <= Double(max) * 1.25
        case .allow15x:
            return Double(count) <= Double(max) * 1.5
        case .allow2x:
            return Double(count) <= Double(max) * 2.0
        }
    }
}

/// What happens to a machine row once its heartbeat window elapses -- **only
/// under a policy whose `requireHeartbeat` is `true`**.
///
/// The server's cull job early-returns for any policy that does not require
/// heartbeats, and `require_heartbeat` defaults to `false`, so on a default
/// policy this strategy never runs and no machine is ever culled no matter how
/// long it reports `HeartbeatStatus.dead`.
public enum HeartbeatCullStrategy: String, Equatable, Sendable {
    /// Deletes the machine row once dead, if the policy requires heartbeats at
    /// all. The server's default value for the column.
    case deactivateDead = "DEACTIVATE_DEAD"
    /// Keeps the dead machine row in place.
    case keepDead = "KEEP_DEAD"

    /// Maps a wire string, falling back to `.deactivateDead`.
    public init(wireValue: String?) {
        self = HeartbeatCullStrategy(rawValue: wireValue ?? "") ?? .deactivateDead
    }
}

/// The grace window after a machine's heartbeat window elapses during which a
/// fresh ping revives it rather than the cull strategy taking effect.
public enum HeartbeatResurrectionStrategy: String, Equatable, Sendable {
    /// No grace window.
    case noRevive = "NO_REVIVE"
    /// One minute of grace.
    case oneMinute = "1_MINUTE_REVIVE"
    /// Two minutes of grace.
    case twoMinutes = "2_MINUTE_REVIVE"
    /// Five minutes of grace.
    case fiveMinutes = "5_MINUTE_REVIVE"
    /// Ten minutes of grace.
    case tenMinutes = "10_MINUTE_REVIVE"
    /// Fifteen minutes of grace.
    case fifteenMinutes = "15_MINUTE_REVIVE"
    /// Always revive, with no time bound.
    case always = "ALWAYS_REVIVE"

    /// Maps a wire string, falling back to `.noRevive`.
    ///
    /// That fallback is what handles the real-world policy-create default
    /// `"NO_RESURRECTION"`, which is not a variant and which the server treats
    /// as no revival.
    public init(wireValue: String?) {
        self = HeartbeatResurrectionStrategy(rawValue: wireValue ?? "") ?? .noRevive
    }
}

/// The check-in cadence unit.
///
/// Its wire values are **lowercase** (`day`/`week`/`month`/`year`), the single
/// casing exception among the protocol's otherwise uppercase enums.
public enum CheckInInterval: String, Equatable, Sendable {
    /// Wire value `day`.
    case day
    /// Wire value `week`.
    case week
    /// Wire value `month`.
    case month
    /// Wire value `year`.
    case year
}

/// The legal `policy.expiration_strategy` values, which decide what an expired
/// licence may still do.
///
/// Modeled as constants rather than a Swift enum because the field is free text
/// on the wire and `Policy.expirationStrategy` is a `String?`; a closed enum
/// would turn a future server value into a decode failure.
public enum ExpirationStrategy {
    /// Default. An expired licence still authenticates; validation reports
    /// `EXPIRED`.
    public static let restrictAccess = "RESTRICT_ACCESS"
    /// An expired licence still authenticates and keeps working.
    public static let maintainAccess = "MAINTAIN_ACCESS"
    /// An expired licence still authenticates.
    public static let allowAccess = "ALLOW_ACCESS"
    /// **The one that changes the auth gate.** An expired licence stops
    /// authenticating entirely: every call fails with
    /// `401 LICENSE_EXPIRED` (`TamgaAPIErrorCode.licenseExpired`) rather than
    /// returning a validation verdict.
    public static let revokeAccess = "REVOKE_ACCESS"

    /// Every value the server accepts, in its own order.
    public static let allValues = [restrictAccess, maintainAccess, allowAccess, revokeAccess]
}

/// The legal `policy.authentication_strategy` values, which decide which
/// credential forms a licence accepts.
///
/// Constants rather than an enum, for the same reason as `ExpirationStrategy`.
public enum AuthenticationStrategy {
    /// Default. Token credentials only -- **license-key auth is refused** with
    /// `401 LICENSE_NOT_ALLOWED`.
    public static let token = "TOKEN"
    /// License-key credentials accepted.
    public static let license = "LICENSE"
    /// Both token and license-key credentials accepted.
    public static let mixed = "MIXED"
    /// Behaves like `token` at the license-key gate: license-key auth is still
    /// refused with `401 LICENSE_NOT_ALLOWED`. It is not an "auth disabled"
    /// switch, despite the name.
    public static let none = "NONE"

    /// Every value the server accepts, in its own order.
    public static let allValues = [token, license, mixed, none]

    /// Whether `AuthTransport.licenseKey` / `.basicLicenseKey` can authenticate
    /// under a policy carrying this strategy. An unrecognized value is treated
    /// as "no", matching the server's own default-deny at that gate.
    public static func permitsLicenseKey(_ strategy: String?) -> Bool {
        strategy == license || strategy == mixed
    }
}

/// The policy attached to a license.
///
/// **`max_memory` and `max_disk` are deliberately absent.** The server's GET
/// response omits both even though validation enforces them, so no client can
/// introspect those two limits -- it can only observe `.tooMuchMemory` or
/// `.tooMuchDisk` after the fact. They are not modeled at all rather than
/// modeled as perpetually-nil fields.
///
/// **Three strategy fields keep their raw string alongside a normalized
/// value.** Freshly created policies really do report `"DENY_ACCESS"` for
/// `overage_strategy` and `"NO_RESURRECTION"` for
/// `heartbeat_resurrection_strategy` -- neither is a real variant, and the
/// server itself treats both as the permissive case. Always read the
/// normalized property; the raw one is there for diagnostics.
public struct Policy: Equatable, Sendable {
    /// The policy's unique id.
    public let id: String
    /// The policy's display name.
    public let name: String?
    /// The id of the product this policy belongs to.
    public let productId: String?
    /// The key/checkout signing scheme configured on this policy.
    public let scheme: LicenseScheme
    /// The machine limit, or `nil` when unlimited.
    public let maxMachines: Int?
    /// The core limit, or `nil` when unlimited.
    public let maxCores: Int?
    /// The process limit, or `nil` when unlimited.
    public let maxProcesses: Int?
    /// The user limit, or `nil` when unlimited.
    public let maxUsers: Int?
    /// The license duration in seconds, or `nil` when perpetual.
    public let duration: Int64?
    /// `policy.heartbeat_duration`, the machine heartbeat window in seconds.
    /// The server honours it and falls back to 600 only when it is null, so
    /// this -- not the fallback -- is what a ping interval should be sized
    /// against. `HeartbeatScheduler.sizedToPolicy` does exactly that;
    /// `HeartbeatScheduler.defaultInterval` is still computed against the 600s
    /// fallback, so a policy setting a shorter window needs either that factory
    /// or an explicit interval.
    public let heartbeatDuration: Int?
    /// How many `checkInInterval` units make up one check-in period.
    public let checkInIntervalCount: Int?
    /// The check-in cadence unit.
    public let checkInInterval: CheckInInterval?
    /// The normalized overage strategy. Prefer this over `overageStrategyRaw`.
    public let overageStrategy: OverageStrategy
    /// The raw `overage_strategy` wire string, for diagnostics.
    public let overageStrategyRaw: String?
    /// The normalized cull strategy.
    public let heartbeatCullStrategy: HeartbeatCullStrategy
    /// The normalized resurrection strategy.
    public let heartbeatResurrectionStrategy: HeartbeatResurrectionStrategy
    /// The raw `heartbeat_resurrection_strategy` wire string, for diagnostics.
    public let heartbeatResurrectionStrategyRaw: String?
    /// What an expired licence may still do. One of
    /// `ExpirationStrategy.allValues`; see that type for the behavioural
    /// difference, which is not cosmetic -- `REVOKE_ACCESS` is the one value
    /// that stops an expired licence authenticating at all.
    public let expirationStrategy: String?
    /// Free text server-side: `FROM_EXPIRY` (default), `FROM_NOW`.
    public let renewalBasis: String?
    /// Which credential forms this policy's licences accept. One of
    /// `AuthenticationStrategy.allValues`.
    ///
    /// **Load-bearing for an embedded client.** `AuthTransport.licenseKey` and
    /// `.basicLicenseKey` work only under `LICENSE` or `MIXED`; the column
    /// defaults to `TOKEN`, and `NONE` behaves like `TOKEN` here, so license-key
    /// auth is off unless a policy turns it on.
    public let authenticationStrategy: String?
    /// Whether licences under this policy must periodically check in.
    public let requireCheckIn: Bool
    /// Whether machines under this policy must send heartbeats.
    ///
    /// **This is the flag that decides whether a machine is ever culled.** It
    /// defaults to `false` server-side and the cull job early-returns whenever
    /// it is unset, so under a default policy a machine reports
    /// `HeartbeatStatus.dead` forever while keeping its row and its seat.
    /// `heartbeatCullStrategy` only takes effect when this is `true`.
    public let requireHeartbeat: Bool
    /// Whether checkout files under this policy are encrypted.
    public let encrypted: Bool
    /// Whether licences under this policy are floating.
    public let floating: Bool
    /// Whether licences under this policy are strict.
    public let strict: Bool
    /// Whether this policy is protected.
    public let isProtected: Bool
    /// When the policy was created.
    public let created: Date?
    /// When the policy was last updated.
    public let updated: Date?
    /// Arbitrary key/value metadata.
    public let metadata: [String: JSONValue]?
    /// The weakest machine fingerprint this policy's vendor wants to see, or
    /// `nil` (the default) for no minimum. The server stores only
    /// `.hardware`, `.hardwareWeak` or `.osInstall` here; a minimum of
    /// `.custom` or `.unreported` would flag nothing.
    ///
    /// **Warn-only.** A machine below it is still activated and still
    /// validates; it is flagged by `Machine.fingerprintBelowMinimum` and by a
    /// `machine.fingerprint.weak` webhook raised at activation. `nil` on a
    /// response from a server that predates it.
    public let fingerprintMinStrength: ServerFingerprintStrength?

    static func fromResource(_ resource: JSONAPIResource<PolicyAttributes>) -> Policy {
        let attrs = resource.attributes
        return Policy(
            id: resource.id,
            name: attrs?.name,
            productId: attrs?.productId,
            scheme: LicenseScheme(wireValue: attrs?.scheme),
            maxMachines: attrs?.maxMachines,
            maxCores: attrs?.maxCores,
            maxProcesses: attrs?.maxProcesses,
            maxUsers: attrs?.maxUsers,
            duration: attrs?.duration,
            heartbeatDuration: attrs?.heartbeatDuration,
            checkInIntervalCount: attrs?.checkInIntervalCount,
            checkInInterval: attrs?.checkInInterval.flatMap(CheckInInterval.init(rawValue:)),
            overageStrategy: OverageStrategy(wireValue: attrs?.overageStrategy),
            overageStrategyRaw: attrs?.overageStrategy,
            heartbeatCullStrategy: HeartbeatCullStrategy(wireValue: attrs?.heartbeatCullStrategy),
            heartbeatResurrectionStrategy: HeartbeatResurrectionStrategy(
                wireValue: attrs?.heartbeatResurrectionStrategy),
            heartbeatResurrectionStrategyRaw: attrs?.heartbeatResurrectionStrategy,
            expirationStrategy: attrs?.expirationStrategy,
            renewalBasis: attrs?.renewalBasis,
            authenticationStrategy: attrs?.authenticationStrategy,
            requireCheckIn: attrs?.requireCheckIn ?? false,
            requireHeartbeat: attrs?.requireHeartbeat ?? false,
            encrypted: attrs?.encrypted ?? false,
            floating: attrs?.floating ?? false,
            strict: attrs?.strict ?? false,
            isProtected: attrs?.protected ?? false,
            created: attrs?.created,
            updated: attrs?.updated,
            metadata: attrs?.metadata,
            fingerprintMinStrength: attrs?.fingerprintMinStrength.map {
                ServerFingerprintStrength(wireValue: $0)
            }
        )
    }
}

/// The JSON:API `attributes` bag for a policy resource.
struct PolicyAttributes: Decodable {
    let name: String?
    let productId: String?
    let scheme: String?
    let maxMachines: Int?
    let maxCores: Int?
    let maxProcesses: Int?
    let maxUsers: Int?
    let duration: Int64?
    let heartbeatDuration: Int?
    let checkInIntervalCount: Int?
    let checkInInterval: String?
    let overageStrategy: String?
    let heartbeatCullStrategy: String?
    let heartbeatResurrectionStrategy: String?
    let expirationStrategy: String?
    let renewalBasis: String?
    let authenticationStrategy: String?
    let requireCheckIn: Bool?
    let requireHeartbeat: Bool?
    let encrypted: Bool?
    let floating: Bool?
    let strict: Bool?
    let protected: Bool?
    let created: Date?
    let updated: Date?
    let metadata: [String: JSONValue]?
    /// A raw string so an unrecognized level reaches `ServerFingerprintStrength`'s
    /// lenient mapping instead of failing the whole policy.
    let fingerprintMinStrength: String?
}
