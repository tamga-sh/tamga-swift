import Foundation
import Synchronization
import Testing

@testable import Tamga

/// A28: a receipt dated far ahead of the trusted time (a restored or forged record) is re-minted.
@Suite("Offline future-dated receipts")
struct OfflineFutureReceiptTests {
    private let accountId = "01936f3e-0000-7000-8000-00000000a001"
    private let productId = "01936f3e-0000-7000-8000-00000000d001"
    private let now: Int64 = 1_800_000_000

    private struct Rig {
        let activator: OfflineActivator
        let backend: OfflineMemoryStateBackend
        let sealer: OfflineStateSealer
    }

    private func rig() throws -> Rig {
        let backend = OfflineMemoryStateBackend()
        let now = self.now
        let activator = try OfflineActivator(config: OfflineConfig(
            accountId: accountId, productId: productId, licenseKey: "KEY",
            fingerprint: OfflineFingerprint(custom: "fp"), trustedKeys: [TestMlDsaKey().signingKey],
            state: backend, clock: { now }))
        let sealer = OfflineStateSealer(
            licenseKey: "KEY", accountId: accountId, productId: productId, fingerprint: "fp")
        return Rig(activator: activator, backend: backend, sealer: sealer)
    }

    private func plant(_ created: Int64, in rig: Rig) throws {
        var record = OfflineStateRecord()
        record.receipts = [
            OfflineStateRecord.Receipt(
                jti: "jti-1", text: "tor1.old", licenseId: "01936f3e-0000-7000-8000-00000000b001",
                machineId: "01936f3e-0000-7000-8000-00000000c001", created: created)
        ]
        try rig.backend.store(rig.sealer.seal(record))
    }

    @Test("a receipt 301 seconds ahead is re-minted at the trusted time, 300 seconds ahead is kept")
    func futureReceipt() throws {
        let rig = try rig()
        let activator = rig.activator
        try plant(now + 300, in: rig)
        let kept = try #require(activator.pendingReceipts().first)
        #expect(kept.request.text == "tor1.old")

        try plant(now + 301, in: rig)
        let reminted = try #require(activator.pendingReceipts().first)
        #expect(reminted.request.text != "tor1.old")
        #expect(reminted.createdAt == now)
        #expect(reminted.jti == "jti-1")
        #expect(try activator.pendingReceipts().first?.request.text == reminted.request.text)
    }
}
