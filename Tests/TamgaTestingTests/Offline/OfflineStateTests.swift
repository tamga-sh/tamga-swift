import Foundation
import Tamga
import TamgaTesting
import Testing

@Suite("Offline activation: the sealed state")
struct OfflineStateTests {
    @Test("the stored record is ciphertext: neither the licence key nor the bundle is readable in it")
    func recordIsSealed() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        let raw = try #require(fixture.backend.raw)
        for needle in [OfflineFixture.licenseKey, "BEGIN TAMGA", "installed"] {
            #expect(raw.range(of: Data(needle.utf8)) == nil)
        }
    }

    @Test("every single flipped bit of the record is stateTampered")
    func anyEditIsTamper() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        let raw = try #require(fixture.backend.raw)
        for position in [0, 5, 11, 12, raw.count / 2, raw.count - 17, raw.count - 1] {
            var edited = raw
            edited[position] ^= 0x01
            try fixture.backend.overwrite(edited)
            #expect(throws: TamgaOfflineError.stateTampered) { try fixture.activator.status() }
        }
        try fixture.backend.overwrite(Data(raw.prefix(20)))
        #expect(throws: TamgaOfflineError.stateTampered) { try fixture.activator.status() }
        try fixture.backend.overwrite(Data())
        #expect(throws: TamgaOfflineError.stateTampered) { try fixture.activator.status() }
        try fixture.backend.overwrite(raw)
        #expect(try fixture.activator.status().state == .installed)
    }

    @Test("a record is bound to its licence key, product, account and fingerprint")
    func recordIsBound() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        let otherKey = try fixture.restarted { $0.licenseKey = "OTHER-KEY" }
        #expect(throws: TamgaOfflineError.stateTampered) { try otherKey.status() }
        let otherDevice = try fixture.restarted { $0.fingerprint = OfflineFingerprint(custom: "another-device") }
        #expect(throws: TamgaOfflineError.stateTampered) { try otherDevice.status() }
        let otherProduct = try fixture.restarted { $0.productId = "01936f3e-0000-7000-8000-00000000d777" }
        #expect(throws: TamgaOfflineError.stateTampered) { try otherProduct.status() }
        let otherAccount = try fixture.restarted { $0.accountId = "01936f3e-0000-7000-8000-00000000a777" }
        #expect(throws: TamgaOfflineError.stateTampered) { try otherAccount.status() }
    }

    @Test("two records of the same state differ: the nonce is fresh each write")
    func nonceIsFresh() throws {
        let fixture = try OfflineFixture()
        _ = try fixture.activator.createRequest(.activate)
        let first = try #require(fixture.backend.raw)
        try fixture.activator.discardPending()
        _ = try fixture.activator.createRequest(.activate)
        #expect(try #require(fixture.backend.raw).prefix(12) != first.prefix(12))
    }

    @Test("a backend that fails to load or store surfaces its error and changes nothing")
    func backendFailures() throws {
        let fixture = try OfflineFixture()
        fixture.backend.failLoads()
        #expect(throws: TamgaOfflineError.stateBackend("test: load refused")) { try fixture.activator.status() }
        fixture.backend.failLoads(false)
        fixture.backend.failStores()
        #expect(throws: TamgaOfflineError.stateBackend("test: store refused")) {
            try fixture.activator.createRequest(.activate)
        }
        fixture.backend.failStores(false)
        #expect(try fixture.activator.status().state == .none)
    }

    @Test("a deactivation that cannot be stored leaves the installed bundle in place")
    func deactivationIsAtomic() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        fixture.backend.failStores()
        #expect(throws: TamgaOfflineError.self) { try fixture.activator.createDeactivationReceipt() }
        fixture.backend.failStores(false)
        #expect(try fixture.activator.status().state == .installed)
    }

    @Test("an import that cannot be stored installs nothing")
    func importIsAtomic() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let bundle = try fixture.answer(request)
        fixture.backend.failStores()
        #expect(throws: TamgaOfflineError.self) { try fixture.activator.importBundle(bundle) }
        fixture.backend.failStores(false)
        #expect(try fixture.activator.status().state == .pending)
        #expect(try fixture.activator.importBundle(bundle).bundle.kind == .activate)
    }

    @Test("the installed bundle is stored canonically: padding in the imported text does not grow the record")
    func canonicalStorage() throws {
        let plain = try OfflineFixture()
        let padded = try OfflineFixture()
        let plainText = try plain.answer(plain.activator.createRequest(.activate))
        let request = try padded.activator.createRequest(.activate)
        let bundle = try padded.answer(request)
        let fill = String(repeating: " \t\n", count: 150_000)
        let swollen = bundle.replacingOccurrences(of: "BUNDLE-----\n", with: "BUNDLE-----\n" + fill)
        #expect(swollen.utf8.count > 400_000)
        _ = try plain.activator.importBundle(plainText)
        _ = try padded.activator.importBundle(swollen)
        let plainSize = try #require(plain.backend.raw).count
        let paddedSize = try #require(padded.backend.raw).count
        #expect(abs(plainSize - paddedSize) < 256)
        #expect(try padded.activator.verifyInstalled().bundle.kind == .activate)
    }

    @Test("the in-memory backend keeps what it is given")
    func memoryBackend() throws {
        let backend = OfflineMemoryStateBackend()
        #expect(try backend.load() == nil)
        try backend.store(Data([1, 2, 3]))
        #expect(try backend.load() == Data([1, 2, 3]))
    }

    @Test("concurrent callers are serialised and never corrupt the record")
    func concurrentCallers() async throws {
        let fixture = try OfflineFixture()
        let activator = fixture.activator
        let requests = try await withThrowingTaskGroup(of: String.self) { group in
            for _ in 0..<8 {
                group.addTask { try activator.createRequest(.activate).text }
            }
            var texts = Set<String>()
            for try await text in group { texts.insert(text) }
            return texts
        }
        #expect(requests.count == 1)
        #expect(try activator.status().state == .pending)
    }
}
