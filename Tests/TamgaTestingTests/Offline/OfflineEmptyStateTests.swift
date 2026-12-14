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
}
