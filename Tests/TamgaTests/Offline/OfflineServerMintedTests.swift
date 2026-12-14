import Foundation
import Synchronization
import Testing

@testable import Tamga

/// Bundles minted by the Tamga API's own encoders (`examples/gen_offline_bundle_fixtures.rs`),
/// vendored from tamga-rust byte for byte: the one place the inner `.lic` and `.machine` files are
/// the server's real ones, so a full import runs against bytes no SDK here produced.
@Suite("Offline server-minted bundles")
struct OfflineServerMintedTests {
    private final class Clock: Sendable {
        private let seconds = Mutex<Int64>(0)
        var now: Int64 { seconds.withLock { $0 } }
        func set(_ value: Int64) { seconds.withLock { $0 = value } }
    }

    private struct Manifest {
        let json: [String: Any]
        var cases: [String: [String: Any]] { json["cases"] as? [String: [String: Any]] ?? [:] }
        func string(_ key: String) -> String { json[key] as? String ?? "" }

        static func load() throws -> Manifest {
            let data = try OfflineVectors.file("manifest", "json", in: "Offline/server-minted")
            return Manifest(json: try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any]))
        }

        func bundle(_ name: String) throws -> String {
            let file = try #require(cases[name]?["bundle_file"] as? String)
            let stem = String(file.dropLast(".tamga".count))
            let data = try OfflineVectors.file(stem, "tamga", in: "Offline/server-minted")
            return try #require(String(bytes: data, encoding: .utf8))
        }
    }

    private final class Rig: Sendable {
        let activator: OfflineActivator
        let backend = OfflineMemoryStateBackend()
        let sealer: OfflineStateSealer
        let clock = Clock()

        init(_ manifest: Manifest, fingerprint: String? = nil) throws {
            let clock = self.clock
            let value = fingerprint ?? manifest.string("fingerprint")
            let config = OfflineConfig(
                accountId: manifest.string("account_id"), productId: manifest.string("product_id"),
                licenseKey: manifest.string("license_key"), fingerprint: OfflineFingerprint(custom: value),
                trustedKeys: [.mlDsa87(publicKey: manifest.string("public_key_b64"))], state: backend,
                clock: { clock.now })
            sealer = OfflineStateSealer(
                licenseKey: manifest.string("license_key"), accountId: manifest.string("account_id"),
                productId: manifest.string("product_id"), fingerprint: value)
            activator = try OfflineActivator(config: config)
        }

        func plant(_ manifest: Manifest, _ name: String) throws {
            let item = try #require(manifest.cases[name])
            let validAt = try #require(item["valid_at"] as? Int64)
            clock.set(validAt)
            var record = try backend.load().map(sealer.open) ?? OfflineStateRecord()
            record.pending = OfflineStateRecord.Pending(
                kind: try #require(OfflineRequestKind(rawValue: item["kind"] as? String ?? "")),
                nonce: item["request_nonce"] as? String ?? "", digest: item["request_digest"] as? String ?? "",
                text: item["request_text"] as? String ?? "", created: validAt - 5)
            try backend.store(sealer.seal(record))
        }
    }

    @Test("the activation bundle installs, then the renewal replaces it")
    func activateThenRenew() throws {
        let manifest = try Manifest.load()
        let rig = try Rig(manifest)
        try rig.plant(manifest, "activate_valid")
        let activated = try rig.activator.importBundle(manifest.bundle("activate_valid"))
        #expect(activated.bundle.kind == .activate)
        #expect(activated.bundle.licenseId == manifest.string("license_id"))
        #expect(activated.bundle.machineId == manifest.string("machine_id"))
        #expect(activated.license.license.id == manifest.string("license_id"))
        _ = try rig.activator.verifyInstalled()

        try rig.plant(manifest, "renew_valid")
        let renewed = try rig.activator.importBundle(manifest.bundle("renew_valid"))
        #expect(renewed.bundle.kind == .renew)
        #expect(renewed.bundle.issuedAt > activated.bundle.issuedAt)
        _ = try rig.activator.verifyInstalled()
    }

    @Test("the same activation bundle on another device is refused")
    func wrongFingerprint() throws {
        let manifest = try Manifest.load()
        let rig = try Rig(manifest, fingerprint: manifest.string("other_fingerprint"))
        try rig.plant(manifest, "activate_wrong_fingerprint")
        #expect(throws: TamgaCheckoutError.fingerprintMismatch) {
            try rig.activator.importBundle(manifest.bundle("activate_wrong_fingerprint"))
        }
        #expect(try rig.activator.status().state == .pending)
    }

    @Test("a renewal issued before the installed activation is bundleOutdated")
    func olderRenewal() throws {
        let manifest = try Manifest.load()
        let rig = try Rig(manifest)
        try rig.plant(manifest, "activate_valid")
        _ = try rig.activator.importBundle(manifest.bundle("activate_valid"))
        try rig.plant(manifest, "renew_older_than_activation")
        #expect(throws: TamgaOfflineError.bundleOutdated) {
            try rig.activator.importBundle(manifest.bundle("renew_older_than_activation"))
        }
    }
}
