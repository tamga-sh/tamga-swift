import Foundation
import Synchronization
import Testing

@testable import Tamga

/// Imports the independently produced vector bundles through a real `OfflineActivator`, so the
/// whole path (envelope, state match, pair verification) is proved against files this repository
/// did not make. The pending request is planted with the nonce and digest the bundle echoes.
@Suite("Offline vector bundles import end to end")
struct OfflineVectorImportTests {
    private let accountId = "01936f3e-0000-7000-8000-00000000a001"
    private let productId = "01936f3e-0000-7000-8000-00000000d001"

    private final class VectorClock: Sendable {
        private let seconds = Mutex<Int64>(0)
        var now: Int64 { seconds.withLock { $0 } }
        func set(_ value: Int64) { seconds.withLock { $0 = value } }
    }

    private final class Rig: Sendable {
        let activator: OfflineActivator
        let backend = OfflineMemoryStateBackend()
        let sealer: OfflineStateSealer
        private let source = VectorClock()

        init(_ vector: BundleVectorCase, vectors: BundleVectors, now: Int64) throws {
            source.set(now)
            let source = self.source
            let accountId = "01936f3e-0000-7000-8000-00000000a001"
            let productId = "01936f3e-0000-7000-8000-00000000d001"
            let config = OfflineConfig(
                accountId: accountId, productId: productId, licenseKey: vectors.licenceKey,
                fingerprint: OfflineFingerprint(custom: vectors.fingerprint), trustedKeys: vector.keys,
                state: backend, clock: { source.now })
            sealer = OfflineStateSealer(
                licenseKey: vectors.licenceKey, accountId: accountId, productId: productId,
                fingerprint: vectors.fingerprint)
            activator = try OfflineActivator(config: config)
        }

        func set(_ value: Int64) { source.set(value) }
    }

    private func plant(_ rig: Rig, answering vector: BundleVectorCase, created: Int64) throws {
        let attributes = try #require(vector.payload).data.attributes
        var record = try rig.backend.load().map(rig.sealer.open) ?? OfflineStateRecord()
        record.pending = OfflineStateRecord.Pending(
            kind: try #require(OfflineRequestKind(rawValue: attributes.kind)), nonce: attributes.requestNonce,
            digest: attributes.requestDigest, text: "tor1.placeholder", created: created)
        try rig.backend.store(rig.sealer.seal(record))
    }

    @Test("each valid activate vector installs and then verifies")
    func activateVectors() throws {
        let vectors = try BundleVectors.load()
        for name in [
            "valid_activate", "valid_activate_single_line_body", "valid_signed_by_second_key_of_the_set",
            "valid_unknown_members"
        ] {
            let vector = try vectors.named(name)
            let iat = try #require(vector.payload).meta.iat
            let rig = try Rig(vector, vectors: vectors, now: iat + 10)
            try plant(rig, answering: vector, created: iat + 5)
            let imported = try rig.activator.importBundle(vector.bundle)
            #expect(imported.bundle.jti == "01936f3e-0000-7000-8000-00000000f001", "\(name)")
            #expect(imported.bundle.expiresAt == 1_796_083_200, "\(name)")
            #expect(try rig.activator.verifyInstalled().bundle.kind == .activate, "\(name)")
        }
    }

    @Test("the renewal vector without exp renews the installed activation")
    func renewVector() throws {
        let vectors = try BundleVectors.load()
        let activate = try vectors.named("valid_activate")
        let renew = try vectors.named("valid_renew_without_exp")
        let activateIat = try #require(activate.payload).meta.iat
        let renewIat = try #require(renew.payload).meta.iat
        let rig = try Rig(activate, vectors: vectors, now: activateIat + 10)
        try plant(rig, answering: activate, created: activateIat + 5)
        _ = try rig.activator.importBundle(activate.bundle)

        rig.set(renewIat + 10)
        try plant(rig, answering: renew, created: renewIat + 5)
        let renewed = try rig.activator.importBundle(renew.bundle)
        #expect(renewed.bundle.kind == .renew)
        #expect(renewed.bundle.expiresAt == nil)
        #expect(try rig.activator.verifyInstalled().bundle.jti == "01936f3e-0000-7000-8000-00000000f002")
    }

    @Test("an installed bundle whose jti is revoked is refused on every read, even if a lost update restored it")
    func revokedInstalledBundleIsRefused() throws {
        let vectors = try BundleVectors.load()
        let vector = try vectors.named("valid_activate")
        let iat = try #require(vector.payload).meta.iat
        let rig = try Rig(vector, vectors: vectors, now: iat + 10)
        try plant(rig, answering: vector, created: iat + 5)
        _ = try rig.activator.importBundle(vector.bundle)
        let before = try #require(try rig.backend.load())
        let installed = try #require(rig.sealer.open(before).installed)

        _ = try rig.activator.createDeactivationReceipt()
        let after = try #require(try rig.backend.load())
        var restored = try rig.sealer.open(after)
        restored.installed = installed
        try rig.backend.store(rig.sealer.seal(restored))

        #expect(throws: TamgaOfflineError.bundleRevoked) { try rig.activator.verifyInstalled() }
        #expect(throws: TamgaOfflineError.bundleRevoked) { try rig.activator.status() }
    }

    @Test("a vector bundle for another device is fingerprintMismatch")
    func otherDevice() throws {
        let vectors = try BundleVectors.load()
        let vector = try vectors.named("valid_activate")
        let iat = try #require(vector.payload).meta.iat
        let backend = OfflineMemoryStateBackend()
        let config = OfflineConfig(
            accountId: accountId, productId: productId, licenseKey: vectors.licenceKey,
            fingerprint: OfflineFingerprint(custom: "another"), trustedKeys: vector.keys, state: backend,
            clock: { iat + 10 })
        #expect(throws: TamgaCheckoutError.fingerprintMismatch) {
            try OfflineActivator(config: config).importBundle(vector.bundle)
        }
    }
}
