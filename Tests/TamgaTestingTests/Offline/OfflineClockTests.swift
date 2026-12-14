import Foundation
import Tamga
import TamgaTesting
import Testing

@Suite("Offline activation: trusted time")
struct OfflineClockTests {
    @Test("trustedNow is the system time on a fresh device")
    func freshDevice() throws {
        let fixture = try OfflineFixture()
        #expect(try fixture.activator.trustedNow() == OfflineFixture.start)
    }

    @Test("a clock set back by more than the tolerance is clockRollback, within it is trusted")
    func rollbackBoundary() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        fixture.clock.advance(1000)
        _ = try fixture.activator.verifyInstalled()
        let seen = fixture.clock.now

        fixture.clock.set(seen - 300)
        #expect(try fixture.activator.verifyInstalled().bundle.kind == .activate)
        #expect(try fixture.activator.trustedNow() == seen)

        fixture.clock.set(seen - 301)
        #expect(throws: TamgaOfflineError.clockRollback(systemNow: seen - 301, highWater: seen)) {
            try fixture.activator.verifyInstalled()
        }
    }

    @Test("the tolerance is configurable between a minute and an hour, and nothing else")
    func toleranceRange() throws {
        let fixture = try OfflineFixture(configure: { $0.rollbackTolerance = 60 })
        try fixture.activate()
        fixture.clock.advance(100)
        _ = try fixture.activator.verifyInstalled()
        fixture.clock.advance(-61)
        #expect(throws: TamgaOfflineError.self) { try fixture.activator.verifyInstalled() }
        for bad: Int64 in [0, 59, 3601, -1] {
            #expect(throws: TamgaOfflineError.self) { try OfflineFixture(configure: { $0.rollbackTolerance = bad }) }
        }
        _ = try OfflineFixture(configure: { $0.rollbackTolerance = 3600 })
    }

    @Test("putting back an older state file cannot lower the time a running process has seen")
    func restoredStateCannotLowerTheMark() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        let backup = try #require(fixture.backend.raw)
        fixture.clock.advance(10_000)
        _ = try fixture.activator.verifyInstalled()
        try fixture.backend.overwrite(backup)
        fixture.clock.advance(-10_000)
        #expect(throws: TamgaOfflineError.self) { try fixture.activator.verifyInstalled() }
    }

    @Test("a verification raises the stored mark at most once a minute")
    func markPersistedOncePerMinute() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        let writes = fixture.backend.storeCount
        fixture.clock.advance(30)
        _ = try fixture.activator.verifyInstalled()
        #expect(fixture.backend.storeCount == writes)
        fixture.clock.advance(30)
        _ = try fixture.activator.verifyInstalled()
        #expect(fixture.backend.storeCount == writes + 1)
        fixture.clock.advance(10)
        _ = try fixture.activator.verifyInstalled()
        #expect(fixture.backend.storeCount == writes + 1)
    }

    @Test("a mark that cannot be stored fails the verification closed")
    func persistFailureFailsClosed() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        fixture.clock.advance(120)
        fixture.backend.failStores()
        #expect(throws: TamgaOfflineError.stateBackend("test: store refused")) {
            try fixture.activator.verifyInstalled()
        }
        fixture.backend.failStores(false)
        _ = try fixture.activator.verifyInstalled()
    }

    @Test("a mark that was persisted survives a restart")
    func markSurvivesRestart() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        fixture.clock.advance(5000)
        _ = try fixture.activator.verifyInstalled()
        fixture.clock.advance(-4000)
        let restarted = try fixture.restarted()
        #expect(throws: TamgaOfflineError.self) { try restarted.verifyInstalled() }
    }

    @Test("importing a fresh renewal recovers from a clock that was once set far forward")
    func importRecoversFromRollbackLockout() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        fixture.clock.advance(10 * 24 * 3600)
        _ = try fixture.activator.verifyInstalled()
        // The user fixes the clock: the device is now locked out.
        fixture.clock.advance(-10 * 24 * 3600)
        #expect(throws: TamgaOfflineError.self) { try fixture.activator.verifyInstalled() }
        let renewal = try fixture.activator.createRequest(.renew)
        let issuedAt = fixture.clock.now
        let renewed = try fixture.activator.importBundle(fixture.answer(renewal, issuedAt: issuedAt + 1))
        #expect(renewed.bundle.issuedAt == issuedAt + 1)
        #expect(try fixture.activator.trustedNow() == issuedAt + 1)
        _ = try fixture.activator.verifyInstalled()
    }

    @Test("a bundle issued a minute ahead of the clock imports and the mark follows its issue time")
    func importRaisesTheMarkToTheIssueTime() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        _ = try fixture.activator.importBundle(fixture.answer(request, issuedAt: fixture.clock.now + 60))
        #expect(try fixture.activator.trustedNow() == OfflineFixture.start + 60)
        #expect(try fixture.activator.verifyInstalled().bundle.kind == .activate)
    }

    @Test("activation recovers from a damaged state and forgets the in-process mark")
    func tamperedActivationStartsOver() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        fixture.clock.advance(5000)
        _ = try fixture.activator.verifyInstalled()
        try fixture.backend.overwrite(Data(repeating: 7, count: 64))
        #expect(throws: TamgaOfflineError.stateTampered) { try fixture.activator.status() }
        #expect(throws: TamgaOfflineError.stateTampered) { try fixture.activator.createRequest(.renew) }
        #expect(throws: TamgaOfflineError.stateTampered) { try fixture.activator.createDeactivationReceipt() }
        fixture.clock.advance(-4000)
        let request = try fixture.activator.createRequest(.activate)
        #expect(try fixture.activator.trustedNow() == fixture.clock.now)
        _ = try fixture.activator.importBundle(fixture.answer(request))
        #expect(try fixture.activator.status().state == .installed)
    }

    @Test("a recovery that fails to store does not forget the in-process time mark")
    func failedRecoveryKeepsTheMark() throws {
        let fixture = try OfflineFixture()
        _ = try fixture.activate()
        let backup = try #require(fixture.backend.raw)
        let start = fixture.clock.now
        fixture.clock.advance(30)
        _ = try fixture.activator.verifyInstalled()  // raises the in-process mark, stores nothing yet
        try fixture.backend.overwrite(Data([1, 2, 3]))
        fixture.backend.failStores()
        #expect(throws: TamgaOfflineError.self) { try fixture.activator.createRequest(.activate) }
        fixture.backend.failStores(false)
        try fixture.backend.overwrite(backup)
        fixture.clock.set(start + 30 - 301)
        #expect(throws: TamgaOfflineError.self) { try fixture.activator.trustedNow() }
    }
}
