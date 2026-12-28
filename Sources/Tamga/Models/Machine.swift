import Foundation

/// A machine's heartbeat state. GOTCHA: the heartbeat window is
/// `policy.heartbeat_duration`, and 600s (10 min) is only the fallback the
/// server applies when that field is null. `HeartbeatScheduler`'s *default*
/// interval is sized against that fallback; `HeartbeatScheduler.sizedToPolicy`
/// reads the policy instead and is the right choice on any policy that sets a
/// shorter window.
public enum HeartbeatStatus: String, Equatable, Sendable {
    /// Wire value `NOT_STARTED` -- never pinged.
    case notStarted = "NOT_STARTED"
    /// Wire value `ALIVE` -- pinged within the window.
    case alive = "ALIVE"
    /// Wire value `DEAD` -- the last ping is older than the heartbeat window.
    ///
    /// **No ping ever returns this**, and since `getMachine(_:)` exists it is
    /// no longer exotic either. Which calls can and cannot produce it, in full:
    ///
    /// | Call | Can report `.dead`? | Why |
    /// |---|---|---|
    /// | `pingHeartbeat` | no | writes `last_heartbeat_at = NOW()`, then judges the machine by that write |
    /// | `resetHeartbeat` | no | nulls the column, so `.notStarted` |
    /// | `createMachine` | no | never sets the column, so `.notStarted` |
    /// | `updateMachine` | **yes** | a write, but it never touches that column |
    /// | `getMachine`, `listMachines` | **yes** | reads |
    /// | `checkOutMachine`, `generateOfflineProof` | **yes** | resolve the row through a read |
    ///
    /// The durable rule is *what the response was built from*, not "read routes
    /// versus write routes": a response derived from a timestamp the same
    /// request just wrote cannot say `.dead`, and `updateMachine` is the write
    /// that proves the route-list version of that rule wrong. `validate` emits
    /// `ValidationCode.heartbeatDead` too, but only through its `scope.fingerprint` path judging a
    /// matched machine's stored `last_heartbeat_at` -- never through a ping's write-then-derive one.
    ///
    /// What `.dead` must not be is a branch in a tick callback -- against a
    /// ping it is unreachable code.
    ///
    /// **It does not mean the row was culled either.** The status is derived
    /// from `last_heartbeat_at` against the window and never consults the
    /// policy's `require_heartbeat`, while the server's cull job early-returns
    /// unless that flag is set -- and it defaults to `false`. On a default
    /// policy nothing is ever culled, so a machine reads `DEAD` indefinitely
    /// while its row and its seat are both still there, and a ping against it
    /// succeeds and revives it.
    ///
    /// So stop a heartbeat loop on no status at all. The signal that the row is
    /// really gone is a `404` from the ping itself (`TamgaError.isNotFound`).
    case dead = "DEAD"
    /// Wire value `RESURRECTED` -- a new ping arrived after a death event was
    /// already recorded, within the resurrection grace window.
    case resurrected = "RESURRECTED"

    init(wireValue: String?) {
        self = HeartbeatStatus(rawValue: wireValue ?? "") ?? .notStarted
    }
}

/// How far a machine's fingerprint can be trusted to identify the hardware, as
/// the **server** rates it (`fingerprint_strength` on a machine,
/// `fingerprint_min_strength` on a policy, `filter[fingerprint_strength]` on
/// the machine list).
///
/// Distinct from `FingerprintStrength`, the lower-case label this SDK *claims*
/// in `metadata.fingerprint` when it activates (`hardware-weak`, ...). The
/// server ignores that claim and rates the machine from the source label alone,
/// in the spelling below; the two types are deliberately not merged.
///
/// An unrecognized wire value decodes to `.unknown` carrying the raw string, so
/// a level the server adds later can never make a machine or policy
/// undecodable. There is deliberately no ordering here: whether a machine is
/// below its policy's minimum is the server's verdict,
/// `Machine.fingerprintBelowMinimum`, and a client-side re-derivation would
/// have to guess where an `.unknown` level ranks.
public enum ServerFingerprintStrength: Equatable, Hashable, Sendable {
    /// Wire value `HARDWARE` -- read from firmware or the boot disk
    /// (`smbios-system-uuid`, `smbios-serial`, `platform-uuid`,
    /// `boot-disk-serial`).
    case hardware
    /// Wire value `HARDWARE_WEAK` -- real hardware, but easy to change
    /// (`permanent-mac`).
    case hardwareWeak
    /// Wire value `OS_INSTALL` -- an id the operating system generated at
    /// install time (`os-machine-id`): it survives neither a reinstall nor a
    /// cloned disk.
    case osInstall
    /// Wire value `CUSTOM` -- a fingerprint the vendor chose. The server can say
    /// nothing about it.
    case custom
    /// Wire value `UNREPORTED` -- the activation reported no provenance, or the
    /// machine predates it. Also what a response that lacks the attribute
    /// reads as.
    case unreported
    /// A level this SDK release does not recognize, carrying the raw wire
    /// value.
    case unknown(String)

    /// Wire value `INSTALLATION` -- an `InstallationIdentity`. A constant rather than a case, so
    /// that adding it breaks no exhaustive `switch`; compare with `==`.
    public static let installation = ServerFingerprintStrength.unknown("INSTALLATION")

    /// Every case with a fixed wire value.
    static let knownValues: [(ServerFingerprintStrength, String)] = [
        (.hardware, "HARDWARE"),
        (.hardwareWeak, "HARDWARE_WEAK"),
        (.osInstall, "OS_INSTALL"),
        (.custom, "CUSTOM"),
        (.unreported, "UNREPORTED")
    ]

    /// Maps a raw wire string, falling back to `.unknown` (with the string
    /// kept) for anything unrecognized. `nil` reads as `.unreported`, which is
    /// what an older server's missing attribute means.
    public init(wireValue: String?) {
        guard let wireValue else {
            self = .unreported
            return
        }
        self = Self.knownValues.first { $0.1 == wireValue }?.0 ?? .unknown(wireValue)
    }

    /// The wire spelling (`"HARDWARE"`, `"HARDWARE_WEAK"`, `"OS_INSTALL"`,
    /// `"CUSTOM"`, `"UNREPORTED"`), or the unrecognized string itself.
    ///
    /// This is what `filter[fingerprint_strength]` takes and what a policy's
    /// `fingerprintMinStrength` is set with.
    public var wireValue: String {
        if case .unknown(let raw) = self {
            return raw
        }
        return Self.knownValues.first { $0.0 == self }?.1 ?? ""
    }
}

/// A machine resource, flattened from the JSON:API `data.id` + `data.attributes`
/// shape, mirroring `License`'s flattening pattern.
///
/// The same type serves two paths: the subset embedded in a checked-out
/// `.machine` file (`Checkout/MachineFile.swift`) and the full resource
/// returned by the machine endpoints. A field the current path does not carry
/// is simply `nil`.
public struct Machine: Equatable, Sendable {
    /// The machine's unique ID.
    public let id: String
    /// The id of the license this machine is activated against. A verified
    /// `.machine` file signs it, which is what lets `verifyLicenseAndMachine`
    /// refuse a machine file paired with another customer's `.lic`.
    public let licenseId: String?
    /// The id of the policy governing the machine's license.
    public let policyId: String?
    /// The id of the user that owns this machine, if any.
    public let ownerId: String?
    /// The id of the group this machine belongs to, if any.
    public let groupId: String?
    /// The id of the environment this machine is scoped to, if any.
    public let environmentId: String?
    /// The machine's fingerprint identifier.
    public let fingerprint: String?
    /// The machine's display name.
    public let name: String?
    /// The machine's platform/OS identifier.
    public let platform: String?
    /// The machine's current heartbeat status.
    public let heartbeatStatus: HeartbeatStatus
    /// When the machine last sent a heartbeat ping.
    public let lastHeartbeatAt: Date?
    /// When the machine was last checked out (offline `.machine` file issued).
    public let lastCheckOutAt: Date?
    /// Arbitrary caller-supplied metadata attached to the machine.
    public let metadata: [String: JSONValue]?
    /// The machine's reported IP address.
    public let ip: String?
    /// The machine's hostname.
    public let hostname: String?
    /// The machine's reported core count.
    public let cores: Int?
    /// The machine's reported memory in **megabytes**, not bytes.
    public let memory: Int64?
    /// The machine's reported disk in **megabytes**, not bytes.
    public let disk: Int64?
    /// When the next heartbeat is expected -- **and what it is computed against
    /// depends on which call produced this machine**, which makes it useless as
    /// a way to discover the heartbeat window.
    ///
    /// `createMachine`, `activateMachine`, `pingHeartbeat`, `resetHeartbeat`
    /// and `updateMachine` return the written row without joining the policy,
    /// so there this is `lastHeartbeatAt` plus the **600s fallback** whatever
    /// the policy says. `getMachine`, `listMachines`, `checkOutMachine` and
    /// `generateOfflineProof` resolve through a query that does join it, so
    /// there it is `lastHeartbeatAt` plus `policy.heartbeatDuration`.
    ///
    /// Two responses for the same machine, seconds apart, can therefore
    /// disagree, and nothing on the wire says which kind you are holding. To
    /// size a ping interval, read the window from the policy --
    /// `HeartbeatScheduler.sizedToPolicy(client:machineId:licenseId:onTick:)`.
    public let nextHeartbeatAt: Date?
    /// When the machine was registered.
    public let created: Date?
    /// When the machine was last updated.
    public let updated: Date?
    /// How the fingerprint was derived: `"tamga-hw-v1"` for a hardware
    /// fingerprint, `"custom"` for one the vendor chose, `nil` when the
    /// activation reported nothing. A self-description the client made, not
    /// something the server verified. `nil` on a response from a server that
    /// predates it.
    public let fingerprintScheme: String?
    /// Which hardware source produced the fingerprint (`"boot-disk-serial"`,
    /// `"smbios-system-uuid"`, `"permanent-mac"`, ...), when the scheme is
    /// `tamga-hw-v1` and the label is one the server knows; `nil` otherwise.
    public let fingerprintSource: String?
    /// How far the fingerprint can be trusted to identify the hardware. The
    /// server derives it from `fingerprintSource` and never from what the
    /// client claims, so a patched client cannot talk its way up.
    /// `.unreported` on a machine created before the server tracked provenance
    /// and on a response from an older server.
    public let fingerprintStrength: ServerFingerprintStrength
    /// `true` when `fingerprintStrength` ranks below the machine's policy's
    /// `Policy.fingerprintMinStrength` *as it is now*, so editing the policy
    /// re-flags machines created under the old minimum. Always `false` when the
    /// policy sets none. A flag only: the server never refuses an activation
    /// over it.
    public let fingerprintBelowMinimum: Bool
    /// Whether the server suspects this machine runs in several places; `nil` from a server
    /// without clone detection.
    public let cloneStatus: CloneStatus?
    /// When the suspicion was first raised.
    public let cloneDetectedAt: Date?
    /// How many heartbeats repeated an already used sequence value.
    public let sequenceDuplicateCount: Int?

    /// The API-facing fields default so the offline decode path, which carries
    /// none of them, can keep constructing a `Machine` unchanged.
    init(
        id: String,
        fingerprint: String?,
        name: String?,
        platform: String?,
        heartbeatStatus: HeartbeatStatus,
        lastHeartbeatAt: Date?,
        lastCheckOutAt: Date?,
        metadata: [String: JSONValue]?,
        ip: String? = nil,
        hostname: String? = nil,
        cores: Int? = nil,
        memory: Int64? = nil,
        disk: Int64? = nil,
        nextHeartbeatAt: Date? = nil,
        created: Date? = nil,
        updated: Date? = nil,
        licenseId: String? = nil,
        policyId: String? = nil,
        ownerId: String? = nil,
        groupId: String? = nil,
        environmentId: String? = nil,
        fingerprintScheme: String? = nil,
        fingerprintSource: String? = nil,
        fingerprintStrength: ServerFingerprintStrength = .unreported,
        fingerprintBelowMinimum: Bool = false,
        cloneStatus: CloneStatus? = nil,
        cloneDetectedAt: Date? = nil,
        sequenceDuplicateCount: Int? = nil
    ) {
        self.cloneStatus = cloneStatus
        self.cloneDetectedAt = cloneDetectedAt
        self.sequenceDuplicateCount = sequenceDuplicateCount
        self.fingerprintScheme = fingerprintScheme
        self.fingerprintSource = fingerprintSource
        self.fingerprintStrength = fingerprintStrength
        self.fingerprintBelowMinimum = fingerprintBelowMinimum
        self.licenseId = licenseId
        self.policyId = policyId
        self.ownerId = ownerId
        self.groupId = groupId
        self.environmentId = environmentId
        self.id = id
        self.fingerprint = fingerprint
        self.name = name
        self.platform = platform
        self.heartbeatStatus = heartbeatStatus
        self.lastHeartbeatAt = lastHeartbeatAt
        self.lastCheckOutAt = lastCheckOutAt
        self.metadata = metadata
        self.ip = ip
        self.hostname = hostname
        self.cores = cores
        self.memory = memory
        self.disk = disk
        self.nextHeartbeatAt = nextHeartbeatAt
        self.created = created
        self.updated = updated
    }

    /// Flattens a raw JSON:API machine resource into a `Machine`. Shared by
    /// `TamgaClient`'s (future) response mapping and `Checkout.MachineFile`'s
    /// embedded-payload parsing.
    static func fromResource(_ resource: JSONAPIResource<MachineAttributes>) -> Machine {
        let attrs = resource.attributes
        return Machine(
            id: resource.id,
            fingerprint: attrs?.fingerprint,
            name: attrs?.name,
            platform: attrs?.platform,
            heartbeatStatus: HeartbeatStatus(wireValue: attrs?.heartbeatStatus),
            lastHeartbeatAt: attrs?.lastHeartbeatAt,
            lastCheckOutAt: attrs?.lastCheckOutAt,
            metadata: attrs?.metadata,
            ip: attrs?.ip,
            hostname: attrs?.hostname,
            cores: attrs?.cores,
            memory: attrs?.memory,
            disk: attrs?.disk,
            nextHeartbeatAt: attrs?.nextHeartbeatAt,
            created: attrs?.created,
            updated: attrs?.updated,
            licenseId: attrs?.licenseId,
            policyId: attrs?.policyId,
            ownerId: attrs?.ownerId,
            groupId: attrs?.groupId,
            environmentId: attrs?.environmentId,
            fingerprintScheme: attrs?.fingerprintScheme,
            fingerprintSource: attrs?.fingerprintSource,
            fingerprintStrength: ServerFingerprintStrength(wireValue: attrs?.fingerprintStrength),
            fingerprintBelowMinimum: attrs?.fingerprintBelowMinimum ?? false,
            cloneStatus: attrs?.cloneStatus.map(CloneStatus.init(rawValue:)),
            cloneDetectedAt: attrs?.cloneDetectedAt,
            sequenceDuplicateCount: attrs?.sequenceDuplicateCount
        )
    }
}

/// The JSON:API `attributes` bag for a machine resource.
struct MachineAttributes: Decodable {
    let fingerprint: String?
    let name: String?
    let platform: String?
    /// Decoded as a raw string, not `HeartbeatStatus` directly -- `HeartbeatStatus`'s
    /// lenient `init(wireValue:)` fallback (unrecognized -> `.notStarted`) only
    /// applies if decoding doesn't already fail on an unrecognized rawValue
    /// first, which a direct `HeartbeatStatus: Decodable` conformance via
    /// `RawRepresentable` would do.
    let heartbeatStatus: String?
    let lastHeartbeatAt: Date?
    let lastCheckOutAt: Date?
    let metadata: [String: JSONValue]?
    let ip: String?
    let hostname: String?
    let cores: Int?
    let memory: Int64?
    let disk: Int64?
    let nextHeartbeatAt: Date?
    let created: Date?
    let updated: Date?
    let licenseId: String?
    let policyId: String?
    let ownerId: String?
    let groupId: String?
    let environmentId: String?
    let fingerprintScheme: String?
    let fingerprintSource: String?
    /// A raw string for the same reason as `heartbeatStatus`: the lenient
    /// `ServerFingerprintStrength.init(wireValue:)` has to see the value, which a
    /// direct `Decodable` conformance would reject first.
    let fingerprintStrength: String?
    let fingerprintBelowMinimum: Bool?
    let cloneStatus: String?
    let cloneDetectedAt: Date?
    let sequenceDuplicateCount: Int?

    // No explicit CodingKeys. This type used to declare snake_case ones, which
    // silently cancelled against the shared decoder's `.convertFromSnakeCase`
    // strategy: the strategy rewrote the wire key `heartbeat_status` to
    // `heartbeatStatus`, then lookup compared that against a CodingKey whose
    // stringValue was `heartbeat_status`, matched nothing, and decoded nil.
    // Every machine came back with `.notStarted` and null timestamps no matter
    // what the server sent. `LicenseAttributes` never had the redundant keys
    // and was always correct.
}
