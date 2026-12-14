import Foundation
import Synchronization

/// Runs the offline (air-gapped) activation flow of one account and product on one machine.
///
/// It does no networking. It builds a request for the customer to carry to the offline
/// activation page, imports the signed bundle that comes back, and re-verifies it at every
/// start against a trusted time that cannot be moved backwards by changing the system clock.
///
/// The methods are synchronous and safe to call from several threads of one process; they
/// block on file I/O, so call them off the main actor. Every update of the stored record is a
/// read-modify-write inside the backend's `withExclusiveAccess`, so several activators or
/// processes sharing one store (the file backend locks a sibling file) do not lose each other's
/// updates; calls that write nothing take no lock. A custom `OfflineStateBackend` must provide
/// that exclusion itself.
///
/// Call `status()` at start-up instead of creating a new request: a request already waiting is
/// shown again by `pendingRequest()`. `verifyInstalled()` runs an ML-DSA-87 verification of a
/// 25-30 KB bundle plus two file verifications on every call (a few milliseconds); the SDK does
/// not cache the result, so call it at start-up and before a gated feature, not per frame.
public final class OfflineActivator: Sendable {
    // The seconds a bundle's `iat` may precede its request's creation (clock skew).
    static let pendingSkewSeconds: Int64 = 300
    // The seconds a bundle's `iat` may lie ahead of the trusted time.
    static let issuedSkewSeconds: Int64 = 60
    // How often a successful verification raises the stored time mark.
    static let highWaterPersistSeconds: Int64 = 60

    let accountId: String
    let productId: String
    let licenseKey: String
    let licenseId: String?
    let fingerprint: OfflineFingerprint
    let trustedKeys: [TamgaSigningKey]
    let backend: any OfflineStateBackend
    let pageBaseURL: String?
    let tolerance: Int64
    let clock: @Sendable () -> Int64
    let licenseOptions: LicenseVerifyOptions
    let sealer: OfflineStateSealer
    /// The highest time this process has seen, which a rolled-back state file cannot lower. All
    /// public methods run inside its lock, which also serialises the state record's updates.
    let highWaterMark = Mutex<Int64>(0)

    /// Validates `config` and returns an activator. Nothing is read or written yet.
    public init(config: OfflineConfig) throws {
        pageBaseURL = try config.validated()
        accountId = config.accountId
        productId = config.productId
        licenseKey = config.licenseKey
        licenseId = config.licenseId
        fingerprint = config.fingerprint
        trustedKeys = config.trustedKeys
        backend = config.state
        tolerance = config.rollbackTolerance
        clock = config.clock ?? { Int64(Date().timeIntervalSince1970) }
        var options = config.licenseOptions
        options.requireEncrypted = true
        options.expectedProductId = config.productId
        licenseOptions = options
        sealer = OfflineStateSealer(
            licenseKey: config.licenseKey, accountId: config.accountId,
            productId: config.productId, fingerprint: config.fingerprint.value)
        // The fingerprint is checked the way a request would check it.
        _ = try makeFields(kind: .activate, licenseId: nil, machineId: nil, machine: OfflineMachineInfo(), now: 0)
            .encode()
    }

    // MARK: - State

    /// Runs `body` under the lock with the in-process time mark.
    func locked<T>(_ body: (inout Int64) throws -> T) rethrows -> T {
        try highWaterMark.withLock { try body(&$0) }
    }

    /// `locked`, and also exclusive against every other activator or process on the same store:
    /// `body` loads, changes and stores the record inside it, so no update is lost.
    func mutating<T>(_ body: (inout Int64) throws -> T) throws -> T {
        try locked { mark in try backend.withExclusiveAccess { try body(&mark) } }
    }

    /// The stored record, or an empty one when nothing is stored.
    func load() throws -> OfflineStateRecord {
        guard let blob = try backend.load() else { return OfflineStateRecord() }
        return try sealer.open(blob)
    }

    /// Stores `record`. The time mark only rises here, except with `resetMark` (a successful
    /// import), where the record's own mark is kept even when it is lower.
    func save(_ record: OfflineStateRecord, mark: inout Int64, resetMark: Bool = false) throws {
        var next = record
        next.writes &+= 1
        if !resetMark { next.highWater = max(next.highWater, mark) }
        try backend.store(try sealer.seal(next))
        mark = resetMark ? next.highWater : max(mark, next.highWater)
    }

    /// `max(system time, mark)`, or `clockRollback` when the system clock is behind the mark by
    /// more than the tolerance. `sys` is the one clock read of the public call that asks.
    func trustedNow(_ record: OfflineStateRecord, sys: Int64, mark: Int64) throws -> Int64 {
        let highWater = max(record.highWater, mark)
        if sys + tolerance < highWater {
            throw TamgaOfflineError.clockRollback(systemNow: sys, highWater: highWater)
        }
        return max(sys, highWater)
    }

    /// The time offline verification trusts, in Unix seconds: the later of the system clock and
    /// the highest time this machine has seen.
    public func trustedNow() throws -> Int64 {
        try locked { mark in
            try trustedNow(try load(), sys: clock(), mark: mark)
        }
    }

    func makeFields(
        kind: OfflineRequestKind, licenseId: String?, machineId: String?, machine: OfflineMachineInfo, now: Int64
    ) throws -> OfflineRequestFields {
        OfflineRequestFields(
            kind: kind, accountId: accountId, productId: productId, licenseId: licenseId, machineId: machineId,
            fingerprint: fingerprint.value, scheme: fingerprint.scheme, source: fingerprint.source,
            machine: machine, nonce: try Self.newNonce(), iat: now, sdk: "tamga-swift/\(TamgaClient.sdkVersion)")
    }

    private static func newNonce() throws -> String {
        var generator = SystemRandomNumberGenerator()
        let bytes = (0..<32).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        return Base64URL.encode(Data(bytes))
    }

    func showAgain(_ kind: OfflineRequestKind, _ text: String) -> OfflineRequest {
        OfflineRequest.make(
            kind: kind, text: text, fingerprint: fingerprint.value, accountId: accountId, pageBaseURL: pageBaseURL)
    }
}

extension OfflineActivator: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "OfflineActivator(account: \(accountId), product: \(productId), licenseKey: <redacted>)"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: ["accountId": accountId, "productId": productId, "licenseKey": "<redacted>"])
    }
}
