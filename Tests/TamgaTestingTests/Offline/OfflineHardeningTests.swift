import Foundation
import Tamga
import TamgaTesting
import Testing

/// A33 (canonical base64), A34 (nothing from nothing), A36 (receipts are never hidden).
@Suite("Offline activation: canonical bundles and receipts")
struct OfflineHardeningTests {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")

    /// The bundle with its `sig` rewritten by `change`, re-armoured (nothing is re-signed).
    private func rewriteSignature(_ bundle: String, _ change: (String) -> String) throws -> String {
        let body = bundle.split(separator: "\n").dropFirst().dropLast().joined()
        let envelope = try #require(Data(base64Encoded: body))
        var fields = try #require(try JSONSerialization.jsonObject(with: envelope) as? [String: String])
        fields["sig"] = change(try #require(fields["sig"]))
        return try TestSigningKey.wrapOfflineBundle(
            enc: try #require(fields["enc"]), signature: try #require(fields["sig"]),
            alg: try #require(fields["alg"]))
    }

    @Test("a signature whose unused padding bits are set is bundleInvalid although the bytes verify")
    func paddingBitsInTheSignature() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let bundle = try fixture.answer(request)
        let loose = try rewriteSignature(bundle) { sig in
            // 4627 bytes leave four unused bits in the last character before "==".
            var characters = Array(sig)
            let index = characters.count - 3
            let value = Self.alphabet.firstIndex(of: characters[index]) ?? 0
            characters[index] = Self.alphabet[value | 1]
            return String(characters)
        }
        #expect(loose != bundle)
        #expect(throws: TamgaOfflineError.bundleInvalid) { try fixture.activator.importBundle(loose) }
        #expect(try fixture.activator.importBundle(bundle).bundle.kind == .activate)
    }

    @Test("a signature with line breaks inside is bundleInvalid")
    func whitespaceInTheSignature() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let wrapped = try rewriteSignature(try fixture.answer(request)) { sig in
            String(sig.prefix(100)) + "\n" + String(sig.dropFirst(100))
        }
        #expect(throws: TamgaOfflineError.bundleInvalid) { try fixture.activator.importBundle(wrapped) }
    }

    @Test("verifying with nothing stored is stateMissing and stores nothing")
    func verifyCreatesNothing() throws {
        let fixture = try OfflineFixture()
        #expect(throws: TamgaOfflineError.stateMissing) { try fixture.activator.verifyInstalled() }
        #expect(fixture.backend.raw == nil)
        #expect(fixture.backend.storeCount == 0)
    }

    @Test("a verification whose installed bundle was replaced meanwhile does not report success")
    func verifyAfterReplacement() throws {
        let fixture = try OfflineFixture()
        _ = try fixture.activate()
        let other = try fixture.restarted()
        fixture.clock.advance(120)
        let result = Box<OfflineRequest?>(nil)
        fixture.backend.afterLoad(number: fixture.backend.loadCount + 1) {
            result.value = try? other.createDeactivationReceipt()
        }
        #expect(throws: TamgaOfflineError.bundleRevoked) { try fixture.activator.verifyInstalled() }
        #expect(result.value != nil)
        #expect(throws: TamgaOfflineError.stateMissing) { try fixture.activator.verifyInstalled() }
    }

    @Test("a stale receipt that cannot be stored is still returned, re-minted, and the call does not throw")
    func receiptSurvivesAFailedStore() throws {
        let fixture = try OfflineFixture()
        _ = try fixture.activate()
        let first = try fixture.activator.createDeactivationReceipt()
        fixture.clock.advance(8 * 24 * 3600)
        fixture.backend.failStores()
        let listed = try #require(fixture.activator.pendingReceipts().first)
        #expect(listed.request.text != first.text)
        #expect(listed.createdAt == fixture.clock.now)
        #expect(try fixture.activator.createDeactivationReceipt().text != first.text)
    }

    @Test("a receipt is re-minted once per window, also with the system clock behind the time mark")
    func remintedOncePerWindow() throws {
        let fixture = try OfflineFixture()
        _ = try fixture.activate()
        let first = try fixture.activator.createDeactivationReceipt()
        fixture.clock.advance(8 * 24 * 3600)
        let second = try #require(fixture.activator.pendingReceipts().first)
        #expect(second.request.text != first.text)
        let stores = fixture.backend.storeCount
        #expect(try fixture.activator.pendingReceipts().first?.request.text == second.request.text)
        #expect(fixture.backend.storeCount == stores)

        // The system clock now runs 400 s behind the highest time this device has seen: the stored
        // receipt looks future-dated by the raw clock, but not by the trusted time.
        fixture.clock.advance(-400)
        #expect(try fixture.activator.pendingReceipts().first?.request.text == second.request.text)
        #expect(fixture.backend.storeCount == stores)
    }

    @Test("reads that find nothing to change never write")
    func readsDoNotWrite() throws {
        let fixture = try OfflineFixture()
        #expect(try fixture.activator.pendingReceipts().isEmpty)
        try fixture.activator.discardPending()
        try fixture.activator.clearDeactivationReceipt(jti: "none")
        #expect(fixture.backend.storeCount == 0)
    }

    @Test("when the state lock cannot be taken, listing and re-showing a stale receipt still return it, re-made")
    func receiptsSurviveALockFailure() throws {
        let fixture = try OfflineFixture()
        _ = try fixture.activate()
        let first = try fixture.activator.createDeactivationReceipt()
        fixture.clock.advance(8 * 24 * 3600)
        fixture.backend.failLock()
        let stores = fixture.backend.storeCount
        let listed = try #require(fixture.activator.pendingReceipts().first)
        #expect(listed.request.text != first.text)
        #expect(listed.createdAt == fixture.clock.now)
        #expect(try fixture.activator.createDeactivationReceipt().text != first.text)
        #expect(fixture.backend.storeCount == stores)
        fixture.backend.failLock(false)
        #expect(try fixture.activator.pendingReceipts().first?.createdAt == fixture.clock.now)
    }

    @Test("calls that write nothing never take the state lock")
    func noWriteNoLock() throws {
        let fixture = try OfflineFixture()
        #expect(throws: TamgaOfflineError.stateMissing) { try fixture.activator.createRequest(.renew) }
        #expect(throws: TamgaOfflineError.stateMissing) { try fixture.activator.createDeactivationReceipt() }
        #expect(try fixture.activator.pendingReceipts().isEmpty)
        try fixture.activator.discardPending()
        #expect(fixture.backend.lockCount == 0)

        let request = try fixture.activator.createRequest(.activate)
        let locks = fixture.backend.lockCount
        #expect(try fixture.activator.createRequest(.activate) == request)
        #expect(fixture.backend.lockCount == locks)

        _ = try fixture.activator.importBundle(fixture.answer(request))
        let afterImport = fixture.backend.lockCount
        #expect(throws: TamgaOfflineError.alreadyInstalled) { try fixture.activator.createRequest(.activate) }
        #expect(fixture.backend.lockCount == afterImport)
    }
}
