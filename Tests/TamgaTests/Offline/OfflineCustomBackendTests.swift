import Foundation
import Synchronization
import Testing

@testable import Tamga

/// A backend written the way an application would: a single activator owns it, so it opts out of
/// exclusion explicitly rather than by omission.
private final class SingleOwnerBackend: OfflineStateBackend {
    private let data = Mutex<Data?>(nil)

    func load() throws -> Data? { data.withLock { $0 } }

    func store(_ value: Data) throws { data.withLock { $0 = value } }

    func withExclusiveAccess<Result>(_ body: () throws -> Result) throws -> Result {
        try withoutExclusion(body)
    }
}

@Suite("Offline custom state backend")
struct OfflineCustomBackendTests {
    @Test("a backend that opts out of exclusion works for one activator, and the opt-out runs the body once")
    func optOut() throws {
        let backend = SingleOwnerBackend()
        let activator = try OfflineActivator(config: OfflineConfig(
            accountId: "01936f3e-0000-7000-8000-00000000a001", productId: "01936f3e-0000-7000-8000-00000000d001",
            licenseKey: "KEY", fingerprint: OfflineFingerprint(custom: "fp"),
            trustedKeys: [TestMlDsaKey().signingKey], state: backend))
        let request = try activator.createRequest(.activate)
        #expect(try activator.pendingRequest() == request)
        #expect(try activator.status().state == .pending)
        #expect(try backend.load() != nil)

        var runs = 0
        #expect(try backend.withoutExclusion { runs += 1; return runs } == 1)
        #expect(throws: TamgaOfflineError.stateTampered) {
            try backend.withoutExclusion { throw TamgaOfflineError.stateTampered }
        }
    }
}
