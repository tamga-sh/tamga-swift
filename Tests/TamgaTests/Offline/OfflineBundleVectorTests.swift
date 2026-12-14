import Foundation
import Testing

@testable import Tamga

/// The shared `offline-bundle-v1.json` vectors, made by an independent generator.
@Suite("Offline bundle vectors")
struct OfflineBundleVectorTests {
    @Test("every valid vector opens and decodes to the payload the file states")
    func validVectors() throws {
        let vectors = try BundleVectors.load()
        let valid = vectors.cases.filter { $0.expect == "ok" }
        #expect(valid.count == 5)
        for vector in valid {
            let expected = try #require(vector.payload, "\(vector.name) has no payload")
            let opened = try OfflineBundle.open(vector.bundle, keys: vector.keys, liveOnly: true).payload
            #expect(opened.data.id == expected.data.id, "\(vector.name)")
            #expect(opened.meta.jti == expected.meta.jti, "\(vector.name)")
            #expect(opened.meta.iat == expected.meta.iat, "\(vector.name)")
            #expect(opened.meta.exp == expected.meta.exp, "\(vector.name)")
            #expect(opened.data.attributes.requestNonce == expected.data.attributes.requestNonce)
            #expect(opened.data.attributes.licenseFile == expected.data.attributes.licenseFile)
            #expect(opened.data.attributes.machineFile == expected.data.attributes.machineFile)
        }
    }

    @Test("the canonical text re-opens to the same payload and is its own canonical form")
    func canonicalText() throws {
        let vectors = try BundleVectors.load()
        for name in ["valid_activate", "valid_activate_single_line_body", "valid_unknown_members"] {
            let vector = try vectors.named(name)
            let first = try OfflineBundle.open(vector.bundle, keys: vector.keys, liveOnly: true)
            let again = try OfflineBundle.open(first.canonical, keys: vector.keys, liveOnly: true)
            #expect(again.canonical == first.canonical, "\(name)")
            #expect(again.payload.meta.jti == first.payload.meta.jti, "\(name)")
            #expect(first.canonical.hasPrefix("-----BEGIN TAMGA OFFLINE BUNDLE-----\n"), "\(name)")
        }
    }

    /// A9/A24: every vector that fails at or before signature verification is the bare
    /// `OFFLINE_BUNDLE_INVALID`: `TamgaOfflineError.bundleInvalid` has no payload to leak, and
    /// each case is asserted against that exact value, never a looser type.
    @Test("every rejected vector is the bare OFFLINE_BUNDLE_INVALID")
    func rejectedVectors() throws {
        let vectors = try BundleVectors.load()
        let rejected = vectors.cases.filter { $0.expect != "ok" && $0.name != "empty_trusted_set" }
        #expect(rejected.count == 21)
        for vector in rejected {
            #expect(vector.expect == "OFFLINE_BUNDLE_INVALID", "\(vector.name)")
            #expect(throws: TamgaOfflineError.bundleInvalid, "\(vector.name)") {
                try OfflineBundle.open(vector.bundle, keys: vector.keys, liveOnly: false)
            }
            #expect(throws: TamgaOfflineError.bundleInvalid, "\(vector.name) (live keys only)") {
                try OfflineBundle.open(vector.bundle, keys: vector.keys, liveOnly: true)
            }
        }
    }

    @Test("an empty key set is a configuration error here, before any bundle is looked at (A10)")
    func emptyTrustedSet() throws {
        let vector = try BundleVectors.load().named("empty_trusted_set")
        #expect(vector.keys.isEmpty)
        let config = OfflineConfig(
            accountId: "01936f3e-0000-7000-8000-00000000a001", productId: "01936f3e-0000-7000-8000-00000000d001",
            licenseKey: "TAMGA-VECTOR-KEY-0001", fingerprint: OfflineFingerprint(custom: "f"),
            trustedKeys: vector.keys, state: OfflineMemoryStateBackend())
        #expect {
            try OfflineActivator(config: config)
        } throws: { error in
            guard case TamgaOfflineError.invalidConfiguration = error else { return false }
            return true
        }
        // The envelope layer on its own still answers with the opaque error.
        #expect(throws: TamgaOfflineError.bundleInvalid) {
            try OfflineBundle.open(vector.bundle, keys: [], liveOnly: false)
        }
    }

    @Test("a vector bundle is not accepted under an unrelated key")
    func wrongKeyNote() throws {
        let vectors = try BundleVectors.load()
        let valid = try vectors.named("valid_activate")
        let stranger = TestMlDsaKey().signingKey
        #expect(throws: TamgaOfflineError.bundleInvalid) {
            try OfflineBundle.open(valid.bundle, keys: [stranger], liveOnly: false)
        }
    }
}
