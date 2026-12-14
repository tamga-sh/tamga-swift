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
        let second = try fixture.activate()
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

    @Test("a device that activated again is installed with the old receipt still outstanding")
    func statusKeepsTheReceiptApart() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        _ = try fixture.activator.createDeactivationReceipt()
        fixture.clock.advance(10)
        try fixture.activate()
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
        for _ in 0..<16 {
            try fixture.activate()
            _ = try fixture.activator.createDeactivationReceipt()
            fixture.clock.advance(1)
        }
        try fixture.activate()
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
