import Foundation
import Tamga
import TamgaTesting
import Testing

/// A25: what each call answers when nothing is stored.
@Suite("Offline activation: nothing installed, nothing pending")
struct OfflineEmptyStateTests {
    @Test("importing with no state record is noPendingRequest whatever the bundle kind")
    func importWithoutState() throws {
        let fixture = try OfflineFixture()
        for kind in ["activate", "renew"] {
            let spec = TestOfflineBundleSpec(
                kind: kind, requestNonce: "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA",
                requestDigest: String(repeating: "a", count: 64),
                claims: TestFileClaims(issuedAt: fixture.clock.now, expiresAt: fixture.clock.now + 1000))
            let bundle = try fixture.signer.offlineBundle(spec)
            #expect(throws: TamgaOfflineError.noPendingRequest) { try fixture.activator.importBundle(bundle) }
        }
    }

    @Test("a renewal bundle with an activation pending is nonceMismatch, never stateMissing")
    func renewBundleWhileActivationPending() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let bundle = try fixture.answer(request) { $0.kind = "renew" }
        #expect(throws: TamgaOfflineError.nonceMismatch) { try fixture.activator.importBundle(bundle) }
    }

    @Test("a renewal request with nothing installed is stateMissing")
    func renewWithoutInstalled() throws {
        let fixture = try OfflineFixture()
        #expect(throws: TamgaOfflineError.stateMissing) { try fixture.activator.createRequest(.renew) }
    }

    @Test("verifying with no record is stateMissing")
    func verifyWithoutRecord() throws {
        let fixture = try OfflineFixture()
        #expect(throws: TamgaOfflineError.stateMissing) { try fixture.activator.verifyInstalled() }
    }

    @Test("refusals of an import take no lock: nothing is created for a bundle nobody asked for")
    func importRefusalsTakeNoLock() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let bundle = try fixture.answer(request)
        let stranger = try OfflineFixture()
        let other = try stranger.answer(stranger.activator.createRequest(.activate))
        let locks = fixture.backend.lockCount
        #expect(throws: TamgaOfflineError.bundleInvalid) { try fixture.activator.importBundle(other) }
        let wrongNonce = try fixture.answer(request) { $0.requestNonce = "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA" }
        #expect(throws: TamgaOfflineError.nonceMismatch) { try fixture.activator.importBundle(wrongNonce) }
        try fixture.activator.discardPending()
        let afterDiscard = fixture.backend.lockCount
        #expect(throws: TamgaOfflineError.noPendingRequest) { try fixture.activator.importBundle(bundle) }
        #expect(fixture.backend.lockCount == afterDiscard)
        #expect(afterDiscard == locks + 1)  // only the discard wrote
    }
}
