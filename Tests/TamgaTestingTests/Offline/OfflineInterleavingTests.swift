import Foundation
import Tamga
import TamgaTesting
import Testing

@Suite("Offline activation: no lost updates")
struct OfflineInterleavingTests {
    @Test("a verification that raises the mark never undoes a deactivation stored meanwhile")
    func deactivationSurvivesAVerification() throws {
        let fixture = try OfflineFixture()
        let installed = try fixture.activate()
        let other = try fixture.restarted()
        fixture.clock.advance(120)  // past the once-a-minute mark write, so the verification stores
        // Interleave: right after the verification loaded its record, another activator
        // deactivates the same seat.
        let deactivation = Box<OfflineRequest?>(nil)
        fixture.backend.afterLoad(number: fixture.backend.loadCount + 1) {
            deactivation.value = try? other.createDeactivationReceipt()
        }
        #expect(throws: TamgaOfflineError.bundleRevoked) { try fixture.activator.verifyInstalled() }
        #expect(deactivation.value != nil)

        let receipts = try fixture.activator.pendingReceipts()
        #expect(receipts.map(\.jti) == [installed.bundle.jti])
        let status = try fixture.activator.status()
        #expect(status.state == .tombstoned)
        #expect(status.receiptOutstanding)
        #expect(throws: TamgaOfflineError.stateMissing) { try fixture.activator.verifyInstalled() }
    }

    @Test("two activators on one store lose none of each other's receipts")
    func twoActivatorsShareAStore() throws {
        let fixture = try OfflineFixture()
        let other = try fixture.restarted()
        try fixture.activate()
        _ = try fixture.activator.createDeactivationReceipt()
        fixture.clock.advance(10)
        let request = try other.createRequest(.activate)
        _ = try other.importBundle(fixture.answer(request) { $0.machineId = OfflineFixture.machineId(1) })
        _ = try other.createDeactivationReceipt()
        #expect(try fixture.activator.pendingReceipts().count == 2)
        #expect(try other.pendingReceipts().count == 2)
    }

    @Test("many threads creating and clearing receipts keep every record consistent")
    func hammer() async throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        _ = try fixture.activator.createDeactivationReceipt()
        let activators = try (0..<4).map { _ in try fixture.restarted() }
        try await withThrowingTaskGroup(of: Void.self) { group in
            for activator in activators {
                group.addTask {
                    for _ in 0..<20 {
                        _ = try activator.pendingReceipts()
                        _ = try activator.status()
                        try activator.discardPending()
                    }
                }
            }
            try await group.waitForAll()
        }
        #expect(try fixture.activator.pendingReceipts().count == 1)
    }
}

/// A reference cell for a closure that has to hand a value back to the test.
final class Box<Value>: @unchecked Sendable {
    var value: Value

    init(_ value: Value) { self.value = value }
}

@Suite("Offline activation: a renewal that lands during a verification")
struct OfflineConcurrentRenewalTests {
    @Test("the verification reports the renewed bundle, not the replaced one and not a failure")
    func renewalDuringVerification() throws {
        let fixture = try OfflineFixture()
        let first = try fixture.activate()
        let other = try fixture.restarted()
        let renewal = try other.createRequest(.renew)
        fixture.clock.advance(120)  // past the once-a-minute mark write, so the verification stores
        let bundle = try fixture.answer(renewal)
        fixture.backend.afterLoad(number: fixture.backend.loadCount + 1) {
            _ = try? other.importBundle(bundle)
        }
        let verified = try fixture.activator.verifyInstalled()
        #expect(verified.bundle.kind == .renew)
        #expect(verified.bundle.jti != first.bundle.jti)
        #expect(try fixture.activator.status().state == .installed)
    }

    @Test("a deactivation during the verification is bundleRevoked and nothing installed is stateMissing")
    func deactivationDuringVerification() throws {
        let fixture = try OfflineFixture()
        _ = try fixture.activate()
        let other = try fixture.restarted()
        fixture.clock.advance(120)
        fixture.backend.afterLoad(number: fixture.backend.loadCount + 1) { _ = try? other.createDeactivationReceipt() }
        #expect(throws: TamgaOfflineError.bundleRevoked) { try fixture.activator.verifyInstalled() }
        #expect(throws: TamgaOfflineError.stateMissing) { try fixture.activator.verifyInstalled() }
    }
}

/// A36c: a path that holds the state lock must never call a helper that takes it again.
@Suite("Offline activation: receipts never deadlock on the state lock")
struct OfflineReceiptLockTests {
    private func completesWithin<Value: Sendable>(
        _ seconds: Double, _ body: @escaping @Sendable () throws -> Value
    ) -> Result<Value, Error>? {
        let done = DispatchSemaphore(value: 0)
        let box = Box<Result<Value, Error>?>(nil)
        let thread = Thread {
            box.value = Result { try body() }
            done.signal()
        }
        thread.start()
        guard done.wait(timeout: .now() + seconds) == .success else { return nil }
        return box.value
    }

    private struct Stale {
        let fixture: OfflineFixture
        let other: OfflineActivator
        let first: OfflineRequest
    }

    private func staleFixture() throws -> Stale {
        let fixture = try OfflineFixture()
        _ = try fixture.activate()
        let first = try fixture.activator.createDeactivationReceipt()
        fixture.clock.advance(8 * 24 * 3600)
        return Stale(fixture: fixture, other: try fixture.restarted(), first: first)
    }

    @Test("listing a stale receipt while another activator re-makes it returns inside two seconds")
    func listingAfterAConcurrentRemint() throws {
        let stale = try staleFixture()
        let (fixture, other, first) = (stale.fixture, stale.other, stale.first)
        fixture.backend.afterLoad(number: fixture.backend.loadCount + 1) { _ = try? other.pendingReceipts() }
        let activator = fixture.activator
        let result = try #require(completesWithin(2) { try activator.pendingReceipts() }, "pendingReceipts stalled")
        let listed = try #require(try result.get().first)
        #expect(listed.request.text != first.text)
        #expect(try fixture.activator.pendingReceipts().count == 1)
    }

    @Test("a seat handed back between the peek and the lock returns that seat's receipt")
    func seatHandedBackBetweenPeekAndLock() throws {
        let fixture = try OfflineFixture()
        _ = try fixture.activate()
        let other = try fixture.restarted()
        let theirs = Box<OfflineRequest?>(nil)
        fixture.backend.afterLoad(number: fixture.backend.loadCount + 1) {
            theirs.value = try? other.createDeactivationReceipt()
        }
        let mine = try fixture.activator.createDeactivationReceipt()
        #expect(theirs.value != nil)
        #expect(mine.text == theirs.value?.text)
        #expect(try fixture.activator.pendingReceipts().count == 1)
    }

    @Test("re-showing a stale receipt that another activator clears meanwhile is stateMissing, not a crash")
    func reshowAfterAConcurrentClear() throws {
        let stale = try staleFixture()
        let (fixture, other) = (stale.fixture, stale.other)
        let jti = try #require(fixture.activator.pendingReceipts().first?.jti)
        fixture.clock.advance(8 * 24 * 3600)  // stale again after the listing above re-made it
        fixture.backend.afterLoad(number: fixture.backend.loadCount + 1) {
            try? other.clearDeactivationReceipt(jti: jti)
        }
        #expect(throws: TamgaOfflineError.stateMissing) { try fixture.activator.createDeactivationReceipt() }
        #expect(try fixture.activator.pendingReceipts().isEmpty)
    }

    @Test("re-showing a stale receipt while another activator hands a seat back returns inside two seconds")
    func reshowAfterAConcurrentHandBack() throws {
        let stale = try staleFixture()
        let (fixture, other, first) = (stale.fixture, stale.other, stale.first)
        // Activate again and hand the new seat back from the other activator, between the first
        // activator's unlocked read and its locked re-load.
        let request = try other.createRequest(.activate)
        let bundle = try fixture.answer(request) { $0.machineId = OfflineFixture.machineId(1) }
        fixture.backend.afterLoad(number: fixture.backend.loadCount + 1) {
            _ = try? other.importBundle(bundle)
            _ = try? other.createDeactivationReceipt()
        }
        let activator = fixture.activator
        let result = try #require(
            completesWithin(2) { try activator.createDeactivationReceipt() }, "createDeactivationReceipt stalled")
        #expect(try result.get().text != first.text)
        #expect(try fixture.activator.pendingReceipts().count == 2)
    }
}
