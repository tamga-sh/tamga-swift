import Foundation
import Tamga
import TamgaTesting
import Testing

@Suite("Offline activation: deactivation receipts and revocation")
struct OfflineReceiptTests {
    @Test("a deactivated bundle replayed later is bundleRevoked, not noPendingRequest")
    func replayAfterDeactivation() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let bundle = try fixture.answer(request)
        _ = try fixture.activator.importBundle(bundle)
        _ = try fixture.activator.createDeactivationReceipt()
        #expect(throws: TamgaOfflineError.bundleRevoked) { try fixture.activator.importBundle(bundle) }
        // Even with a fresh request waiting the revoked bundle stays refused.
        _ = try fixture.activator.createRequest(.activate)
        #expect(throws: TamgaOfflineError.bundleRevoked) { try fixture.activator.importBundle(bundle) }
    }

    @Test("deactivate, activate again and deactivate again leaves two receipts")
    func receiptsAreAList() throws {
        let fixture = try OfflineFixture()
        let first = try fixture.activate()
        let firstReceipt = try fixture.activator.createDeactivationReceipt()
        fixture.clock.advance(10)
        let second = try fixture.activate(machineId: OfflineFixture.machineId(1))
        let secondReceipt = try fixture.activator.createDeactivationReceipt()

        let receipts = try fixture.activator.pendingReceipts()
        #expect(receipts.map(\.jti) == [first.bundle.jti, second.bundle.jti])
        #expect(receipts.map(\.request) == [firstReceipt, secondReceipt])
        #expect(receipts.allSatisfy { $0.licenseId == OfflineFixture.licenseId })

        try fixture.activator.clearDeactivationReceipt(jti: first.bundle.jti)
        #expect(try fixture.activator.pendingReceipts().map(\.jti) == [second.bundle.jti])
        try fixture.activator.clearDeactivationReceipt(jti: "unknown")
        try fixture.activator.clearDeactivationReceipt(jti: second.bundle.jti)
        #expect(try fixture.activator.pendingReceipts().isEmpty)
        #expect(try !fixture.activator.status().receiptOutstanding)
    }

    @Test("importing an activate bundle for the same machine voids that machine's receipts (A40)")
    func activateImportVoidsReceiptsOfThatMachine() throws {
        let fixture = try OfflineFixture()
        let first = try fixture.activate()
        let released = try fixture.activator.createDeactivationReceipt()
        #expect(try fixture.activator.pendingReceipts().map(\.request) == [released])
        fixture.clock.advance(10)
        // The server adopts the same machine for the new activation.
        let second = try fixture.activate()
        #expect(second.bundle.machineId == first.bundle.machineId)
        #expect(try fixture.activator.pendingReceipts().isEmpty)
        #expect(try !fixture.activator.status().receiptOutstanding)
        // Stored, not only filtered on the way out: a restart sees the same.
        #expect(try fixture.restarted().pendingReceipts().isEmpty)
    }

    @Test("importing a bundle leaves the receipts of other machines alone (A40)")
    func importKeepsReceiptsOfOtherMachines() throws {
        let fixture = try OfflineFixture()
        let otherMachine = "01936f3e-0000-7000-8000-00000000b002"
        let request = try fixture.activator.createRequest(.activate)
        let other = try fixture.activator.importBundle(
            fixture.answer(request) { $0.machineId = otherMachine })
        let kept = try fixture.activator.createDeactivationReceipt()
        fixture.clock.advance(10)
        // The default machine is a different one: the other machine's receipt must survive.
        let current = try fixture.activate()
        #expect(current.bundle.machineId != other.bundle.machineId)
        let receipts = try fixture.activator.pendingReceipts()
        #expect(receipts.map(\.request) == [kept])
        #expect(receipts.map(\.machineId) == [otherMachine])
    }

    @Test("a device that activated again is installed with the old receipt still outstanding")
    func statusKeepsTheReceiptApart() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        _ = try fixture.activator.createDeactivationReceipt()
        fixture.clock.advance(10)
        try fixture.activate(machineId: OfflineFixture.machineId(1))
        let status = try fixture.activator.status()
        #expect(status.state == .installed)
        #expect(status.receiptOutstanding)
    }

    @Test("with nothing installed the latest receipt is shown again, and with none it is stateMissing")
    func receiptShownAgain() throws {
        let fixture = try OfflineFixture()
        #expect(throws: TamgaOfflineError.stateMissing) { try fixture.activator.createDeactivationReceipt() }
        try fixture.activate()
        let receipt = try fixture.activator.createDeactivationReceipt()
        #expect(try fixture.activator.createDeactivationReceipt() == receipt)
        let restarted = try fixture.restarted()
        #expect(try restarted.createDeactivationReceipt() == receipt)
    }

    @Test("the seventeenth receipt is receiptLimit and leaves the installed bundle alone")
    func receiptLimit() throws {
        let fixture = try OfflineFixture()
        for number in 0..<16 {
            try fixture.activate(machineId: OfflineFixture.machineId(number))
            _ = try fixture.activator.createDeactivationReceipt()
            fixture.clock.advance(1)
        }
        try fixture.activate(machineId: OfflineFixture.machineId(16))
        #expect(throws: TamgaOfflineError.receiptLimit) { try fixture.activator.createDeactivationReceipt() }
        #expect(try fixture.activator.status().state == .installed)
        _ = try fixture.activator.verifyInstalled()
        let oldest = try #require(fixture.activator.pendingReceipts().first)
        try fixture.activator.clearDeactivationReceipt(jti: oldest.jti)
        _ = try fixture.activator.createDeactivationReceipt()
    }

    @Test("only the last sixteen revoked bundles are remembered")
    func tombstonesAreBounded() throws {
        let fixture = try OfflineFixture()
        var firstBundle = ""
        for index in 0..<17 {
            let request = try fixture.activator.createRequest(.activate)
            let bundle = try fixture.answer(request)
            if index == 0 { firstBundle = bundle }
            _ = try fixture.activator.importBundle(bundle)
            _ = try fixture.activator.createDeactivationReceipt()
            let delivered = try #require(fixture.activator.pendingReceipts().first)
            try fixture.activator.clearDeactivationReceipt(jti: delivered.jti)
            fixture.clock.advance(1)
        }
        // The oldest tombstone fell off the list: replaying it is a plain "no request waiting".
        #expect(throws: TamgaOfflineError.noPendingRequest) { try fixture.activator.importBundle(firstBundle) }
    }

    @Test("a deactivation receipt carries the installed ids and no machine description")
    func receiptContent() throws {
        let fixture = try OfflineFixture()
        let installed = try fixture.activate()
        let receipt = try fixture.activator.createDeactivationReceipt()
        let object = try OfflineFlowTests.payload(of: receipt.text)
        #expect(object["kind"] as? String == "deactivate")
        #expect(object["license_id"] as? String == installed.bundle.licenseId)
        #expect(object["machine_id"] as? String == installed.bundle.machineId)
        #expect((object["machine"] as? [String: Any])?.isEmpty == true)
    }
}

@Suite("Offline activation: receipt freshness and future-dated requests")
struct OfflineFreshnessTests {
    private static let week: Int64 = 7 * 24 * 3600

    @Test("a receipt shown again within seven days is the same request, and exposes its creation time")
    func freshReceiptIsStable() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        let created = fixture.clock.now
        let receipt = try fixture.activator.createDeactivationReceipt()
        fixture.clock.advance(Self.week)
        let listed = try #require(fixture.activator.pendingReceipts().first)
        #expect(listed.request == receipt)
        #expect(listed.createdAt == created)
        #expect(try fixture.activator.createDeactivationReceipt() == receipt)
    }

    @Test("a receipt older than seven days is re-minted when listed, keeping its jti and ids")
    func staleReceiptIsReminted() throws {
        let fixture = try OfflineFixture()
        let installed = try fixture.activate()
        let original = try fixture.activator.createDeactivationReceipt()
        fixture.clock.advance(Self.week + 1)
        let listed = try #require(fixture.activator.pendingReceipts().first)
        #expect(listed.request.text != original.text)
        #expect(listed.jti == installed.bundle.jti)
        #expect(listed.licenseId == installed.bundle.licenseId)
        #expect(listed.machineId == installed.bundle.machineId)
        #expect(listed.createdAt == fixture.clock.now)
        let object = try OfflineFlowTests.payload(of: listed.request.text)
        #expect(object["kind"] as? String == "deactivate")
        #expect(object["iat"] as? Int64 == fixture.clock.now)
        // Stored: a restart shows the re-minted one, not another.
        #expect(try fixture.restarted().pendingReceipts().first?.request == listed.request)
    }

    @Test("with nothing installed a stale receipt is re-minted by createDeactivationReceipt too")
    func staleReceiptRemintedOnReshow() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        let original = try fixture.activator.createDeactivationReceipt()
        fixture.clock.advance(Self.week + 1)
        let again = try fixture.activator.createDeactivationReceipt()
        #expect(again.text != original.text)
        #expect(try fixture.activator.createDeactivationReceipt() == again)
        #expect(try fixture.activator.pendingReceipts().count == 1)
    }

    @Test("a pending activation older than seven days is not re-minted")
    func pendingIsNotReminted() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        fixture.clock.advance(Self.week + 1)
        #expect(try fixture.activator.pendingRequest() == request)
        #expect(try fixture.activator.importBundle(fixture.answer(request)).bundle.kind == .activate)
    }

    @Test("a request made while the clock ran ahead is not live once the clock is back")
    func futureDatedPendingIsNotLive() throws {
        let fixture = try OfflineFixture()
        fixture.clock.advance(10_000)
        let ahead = try fixture.activator.createRequest(.activate)
        fixture.clock.advance(-10_000)
        #expect(throws: TamgaOfflineError.noPendingRequest) { try fixture.activator.pendingRequest() }
        #expect(throws: TamgaOfflineError.noPendingRequest) {
            try fixture.activator.importBundle(fixture.answer(ahead))
        }
        #expect(try fixture.activator.status().state == .none)
        let replacement = try fixture.activator.createRequest(.activate)
        #expect(replacement.text != ahead.text)
        #expect(try fixture.activator.importBundle(fixture.answer(replacement)).bundle.kind == .activate)
    }

    @Test("a request created 300 seconds ahead is still live, 301 is not")
    func futureSkewBoundary() throws {
        let fixture = try OfflineFixture()
        fixture.clock.advance(300)
        let request = try fixture.activator.createRequest(.activate)
        fixture.clock.advance(-300)
        #expect(try fixture.activator.pendingRequest() == request)
        fixture.clock.advance(-1)
        #expect(throws: TamgaOfflineError.noPendingRequest) { try fixture.activator.pendingRequest() }
    }
}
