import Foundation
import Synchronization
import Tamga
import TamgaTesting

/// A settable clock for the activator: no offline test reads the wall clock.
final class OfflineTestClock: Sendable {
    private let seconds: Mutex<Int64>

    init(_ start: Int64) { seconds = Mutex(start) }

    var now: Int64 { seconds.withLock { $0 } }

    func set(_ value: Int64) { seconds.withLock { $0 = value } }

    func advance(_ delta: Int64) { seconds.withLock { $0 += delta } }
}

/// A backend that wraps another one so a test can inspect, tamper with, fail or roll back the
/// stored record.
final class OfflineInspectableBackend: OfflineStateBackend {
    private struct Failures {
        var store = false
        var load = false
        var lock = false
    }

    private let inner = OfflineMemoryStateBackend()
    private let failures = Mutex(Failures())
    private let stores = Mutex(0)
    private let loads = Mutex(0)
    private let locks = Mutex(0)
    private let hook = Mutex<(@Sendable (Int) -> Void)?>(nil)

    var storeCount: Int { stores.withLock { $0 } }

    func failStores(_ fail: Bool = true) { failures.withLock { $0.store = fail } }

    /// Makes taking the exclusive access fail, the way a read-only volume or a timeout does.
    func failLock(_ fail: Bool = true) { failures.withLock { $0.lock = fail } }

    var lockCount: Int { locks.withLock { $0 } }

    func failLoads(_ fail: Bool = true) { failures.withLock { $0.load = fail } }

    var loadCount: Int { loads.withLock { $0 } }

    /// Runs `body` right after the load with this 1-based index has read the record, which is how
    /// a test interleaves another activator's write into the middle of a call.
    func afterLoad(number: Int, _ body: @escaping @Sendable () -> Void) {
        hook.withLock { current in
            _ = current
            current = { index in if index == number { body() } }
        }
    }

    func load() throws -> Data? {
        if failures.withLock({ $0.load }) { throw TamgaOfflineError.stateBackend("test: load refused") }
        let data = try inner.load()
        let index = loads.withLock { count -> Int in
            count += 1
            return count
        }
        hook.withLock { $0 }?(index)
        return data
    }

    func withExclusiveAccess<Result>(_ body: () throws -> Result) throws -> Result {
        locks.withLock { $0 += 1 }
        if failures.withLock({ $0.lock }) { throw TamgaOfflineError.stateBackend("test: lock refused") }
        return try inner.withExclusiveAccess(body)
    }

    func store(_ data: Data) throws {
        if failures.withLock({ $0.store }) { throw TamgaOfflineError.stateBackend("test: store refused") }
        stores.withLock { $0 += 1 }
        try inner.store(data)
    }

    /// The raw record, for a test that copies it aside (a backup) or flips a byte.
    var raw: Data? { try? inner.load() }

    func overwrite(_ data: Data?) throws {
        if let data { try inner.store(data) }
    }
}

/// One signer, one clock and one activator over an inspectable backend, plus the helpers that
/// answer a request the way the server would.
struct OfflineFixture {
    static let accountId = TestOfflineBundleSpec.defaultAccountId
    static let productId = TestLicensePayload().productId ?? ""
    static let licenseKey = TestLicensePayload().key ?? ""
    static let licenseId = TestLicensePayload().id
    static let fingerprint = "test-fingerprint-0001"
    static let start: Int64 = 1_800_000_000

    let signer: TestSigningKey
    let clock: OfflineTestClock
    let backend: OfflineInspectableBackend
    let activator: OfflineActivator

    init(
        signer: TestSigningKey? = nil,
        clock: OfflineTestClock = OfflineTestClock(OfflineFixture.start),
        backend: OfflineInspectableBackend = OfflineInspectableBackend(),
        extraKeys: [TamgaSigningKey] = [],
        configure: (inout OfflineConfig) -> Void = { _ in }
    ) throws {
        let signer = try signer ?? TestSigningKey()
        var config = Self.config(signer: signer, clock: clock, backend: backend, extraKeys: extraKeys)
        configure(&config)
        self.signer = signer
        self.clock = clock
        self.backend = backend
        activator = try OfflineActivator(config: config)
    }

    static func config(
        signer: TestSigningKey, clock: OfflineTestClock, backend: any OfflineStateBackend,
        extraKeys: [TamgaSigningKey] = []
    ) -> OfflineConfig {
        OfflineConfig(
            accountId: accountId, productId: productId, licenseKey: licenseKey,
            fingerprint: OfflineFingerprint(custom: fingerprint),
            trustedKeys: [signer.signingKey] + extraKeys, state: backend,
            pageBaseURL: "https://console.example.com", clock: { clock.now })
    }

    /// A second activator over the same state and clock: what a restart looks like.
    func restarted(configure: (inout OfflineConfig) -> Void = { _ in }) throws -> OfflineActivator {
        var config = Self.config(signer: signer, clock: clock, backend: backend)
        configure(&config)
        return try OfflineActivator(config: config)
    }

    /// The bundle the server would send for `request`, issued now and valid for `ttl` seconds.
    func answer(
        _ request: OfflineRequest, issuedAt: Int64? = nil, ttl: Int64 = 30 * 24 * 3600,
        tweak: (inout TestOfflineBundleSpec) -> Void = { _ in }
    ) throws -> String {
        let issued = issuedAt ?? clock.now
        var spec = TestOfflineBundleSpec(
            request: request.text, claims: TestFileClaims(issuedAt: issued, expiresAt: issued + ttl))
        tweak(&spec)
        return try signer.offlineBundle(spec)
    }

    /// A machine id other than the default one. An activate or renew import voids the receipts of
    /// its own machine (A40), so a test that wants several receipts to coexist activates a
    /// different machine each time.
    static func machineId(_ number: Int) -> String {
        "01936f3e-0000-7000-8000-" + String(format: "%012x", 0xf000 + number)
    }

    /// Activates and returns the verified result; `machineId` is the machine the server adopts
    /// (the default one when `nil`).
    @discardableResult
    func activate(machineId: String? = nil) throws -> VerifiedOffline {
        let request = try activator.createRequest(.activate)
        return try activator.importBundle(answer(request) { if let machineId { $0.machineId = machineId } })
    }
}
