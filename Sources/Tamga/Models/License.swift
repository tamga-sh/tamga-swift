import Foundation

/// A license resource, flattened from the JSON:API `data.id` + `data.attributes`
/// shape for ergonomic use -- mirrors tamga-dotnet's `License` flattening
/// pattern.
///
/// The same type serves two paths: the subset embedded in a checked-out `.lic`
/// file (`Checkout/LicenseFile.swift`) and the full resource returned by the
/// validation and check-in endpoints. A field the current path does not carry
/// is simply `nil` or zero -- an offline file, for instance, carries no
/// `status` or `machinesCount`.
///
/// The product, policy, owner, group and environment ids are flat attributes
/// of the resource (`product_id`, `policy_id`, `owner_id`, `group_id`,
/// `environment_id`), not `relationships`, and are modelled here. A verified
/// `.lic` file always carries `productId` and `policyId` inside its signed
/// payload; online responses may omit them, so they stay optional.
///
/// `description`, `debugDescription` and `dump` print `key` as `***`: a
/// license key is a credential and must not land in a log line by accident.
public struct License: Equatable, Sendable {
    /// The license's unique identifier.
    public let id: String
    /// The id of the policy governing this license.
    public let policyId: String?
    /// The id of the product this license belongs to. The value an app compares
    /// against its own product id so a licence for another product on the same
    /// account is refused.
    public let productId: String?
    /// The id of the user that owns this license, if any.
    public let ownerId: String?
    /// The id of the group this license belongs to, if any.
    public let groupId: String?
    /// The id of the environment this license is scoped to, if any.
    public let environmentId: String?
    /// The core-count limit carried on the license.
    public let maxCores: Int?
    /// The memory limit carried on the license, in megabytes.
    public let maxMemory: Int64?
    /// The disk limit carried on the license, in megabytes.
    public let maxDisk: Int64?
    /// The process limit carried on the license.
    public let maxProcesses: Int?
    /// The entitlement codes, sorted ascending, as signed into a checkout
    /// payload. `nil` when the file or response carries no such field (a file
    /// an older server produced, or any ordinary licence JSON). Gate features on
    /// this, never on an unsigned `included` block.
    public let entitlements: [String]?
    /// The license key string.
    public let key: String?
    /// Whether the license has been manually suspended.
    public let suspended: Bool
    /// The license's expiration timestamp, if any.
    public let expiry: Date?
    /// Timestamp of the license's last successful validation, if any.
    public let lastValidatedAt: Date?
    /// Timestamp of the license's last check-in, if any.
    public let lastCheckInAt: Date?
    /// Arbitrary key/value metadata attached to the license.
    public let metadata: [String: JSONValue]?
    /// The license's display name.
    public let name: String?
    /// The license status string. Absent when decoded from an offline file.
    public let status: String?
    /// The key/checkout signing scheme, as a raw wire string.
    public let scheme: String?
    /// The machine limit carried on the license.
    public let maxMachines: Int?
    /// The user limit carried on the license.
    public let maxUsers: Int?
    /// How many machines are currently registered against this license.
    public let machinesCount: Int
    /// When the license was last checked out.
    public let lastCheckOutAt: Date?
    /// When the license was created.
    public let created: Date?
    /// When the license was last updated.
    public let updated: Date?
    /// Whether the license is protected.
    public let isProtected: Bool
    /// Whether the license is floating.
    public let floating: Bool
    /// Whether the license is strict.
    public let strict: Bool
    /// Whether checkout files for this license are encrypted.
    public let encrypted: Bool

    /// The API-facing fields default so the offline decode path, which carries
    /// none of them, can keep constructing a `License` unchanged.
    init(
        id: String,
        key: String?,
        suspended: Bool,
        expiry: Date?,
        lastValidatedAt: Date?,
        lastCheckInAt: Date?,
        metadata: [String: JSONValue]?,
        name: String? = nil,
        status: String? = nil,
        scheme: String? = nil,
        maxMachines: Int? = nil,
        maxUsers: Int? = nil,
        machinesCount: Int = 0,
        lastCheckOutAt: Date? = nil,
        created: Date? = nil,
        updated: Date? = nil,
        isProtected: Bool = false,
        floating: Bool = false,
        strict: Bool = false,
        encrypted: Bool = false,
        policyId: String? = nil,
        productId: String? = nil,
        ownerId: String? = nil,
        groupId: String? = nil,
        environmentId: String? = nil,
        maxCores: Int? = nil,
        maxMemory: Int64? = nil,
        maxDisk: Int64? = nil,
        maxProcesses: Int? = nil,
        entitlements: [String]? = nil
    ) {
        self.policyId = policyId
        self.productId = productId
        self.ownerId = ownerId
        self.groupId = groupId
        self.environmentId = environmentId
        self.maxCores = maxCores
        self.maxMemory = maxMemory
        self.maxDisk = maxDisk
        self.maxProcesses = maxProcesses
        self.entitlements = entitlements
        self.id = id
        self.key = key
        self.suspended = suspended
        self.expiry = expiry
        self.lastValidatedAt = lastValidatedAt
        self.lastCheckInAt = lastCheckInAt
        self.metadata = metadata
        self.name = name
        self.status = status
        self.scheme = scheme
        self.maxMachines = maxMachines
        self.maxUsers = maxUsers
        self.machinesCount = machinesCount
        self.lastCheckOutAt = lastCheckOutAt
        self.created = created
        self.updated = updated
        self.isProtected = isProtected
        self.floating = floating
        self.strict = strict
        self.encrypted = encrypted
    }

    /// Flattens a raw JSON:API license resource into a `License`. Shared by
    /// `TamgaClient`'s (future) response mapping and `Checkout.LicenseFile`'s
    /// embedded-payload parsing, so both paths produce an identically-shaped
    /// result.
    static func fromResource(_ resource: JSONAPIResource<LicenseAttributes>) -> License {
        let attrs = resource.attributes
        return License(
            id: resource.id,
            key: attrs?.key,
            suspended: attrs?.suspended ?? false,
            expiry: attrs?.expiry,
            lastValidatedAt: attrs?.lastValidatedAt,
            lastCheckInAt: attrs?.lastCheckInAt,
            metadata: attrs?.metadata,
            name: attrs?.name,
            status: attrs?.status,
            scheme: attrs?.scheme,
            maxMachines: attrs?.maxMachines,
            maxUsers: attrs?.maxUsers,
            machinesCount: attrs?.machinesCount ?? 0,
            lastCheckOutAt: attrs?.lastCheckOutAt,
            created: attrs?.created,
            updated: attrs?.updated,
            isProtected: attrs?.protected ?? false,
            floating: attrs?.floating ?? false,
            strict: attrs?.strict ?? false,
            encrypted: attrs?.encrypted ?? false,
            policyId: attrs?.policyId,
            productId: attrs?.productId,
            ownerId: attrs?.ownerId,
            groupId: attrs?.groupId,
            environmentId: attrs?.environmentId,
            maxCores: attrs?.maxCores,
            maxMemory: attrs?.maxMemory,
            maxDisk: attrs?.maxDisk,
            maxProcesses: attrs?.maxProcesses,
            entitlements: attrs?.entitlements
        )
    }
}

/// The JSON:API `attributes` bag for a license resource.
struct LicenseAttributes: Decodable {
    let key: String?
    // Optional, though the server always sends them today. A non-optional
    // scalar here makes one omitted field fail the whole response decode,
    // which is the opposite of the forward-compatibility stance the rest of
    // this SDK takes -- unknown fields are ignored, so missing ones should not
    // be fatal either.
    let suspended: Bool?
    let expiry: Date?
    let lastValidatedAt: Date?
    let lastCheckInAt: Date?
    let metadata: [String: JSONValue]?
    let name: String?
    let status: String?
    let scheme: String?
    let maxMachines: Int?
    let maxUsers: Int?
    let machinesCount: Int?
    let lastCheckOutAt: Date?
    let created: Date?
    let updated: Date?
    let protected: Bool?
    let floating: Bool?
    let strict: Bool?
    let encrypted: Bool?
    let policyId: String?
    let productId: String?
    let ownerId: String?
    let groupId: String?
    let environmentId: String?
    let maxCores: Int?
    let maxMemory: Int64?
    let maxDisk: Int64?
    let maxProcesses: Int?
    let entitlements: [String]?
}

// MARK: - Redaction

extension License: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    static let redactedKey = "***"

    public var description: String {
        "License(id: \(id), key: \(key == nil ? "nil" : Self.redactedKey), status: \(status ?? "nil"))"
    }

    public var debugDescription: String { description }

    /// Every stored property, with `key` replaced, so `dump` stays useful
    /// without printing the credential.
    public var customMirror: Mirror {
        Mirror(self, children: [
            "id": id,
            "key": key == nil ? "nil" : Self.redactedKey,
            "policyId": policyId as Any,
            "productId": productId as Any,
            "status": status as Any,
            "suspended": suspended,
            "expiry": expiry as Any,
            "metadata": metadata as Any,
            "name": name as Any,
            "scheme": scheme as Any,
            "encrypted": encrypted
        ], displayStyle: .struct)
    }
}
