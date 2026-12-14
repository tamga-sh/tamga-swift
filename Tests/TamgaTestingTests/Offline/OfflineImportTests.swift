import Foundation
import Tamga
import TamgaTesting
import Testing

@Suite("Offline activation: import refusals")
struct OfflineImportTests {
    @Test("a bundle with no request waiting is noPendingRequest, also a second import of the same one")
    func noPending() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let bundle = try fixture.answer(request)
        _ = try fixture.activator.importBundle(bundle)
        #expect(throws: TamgaOfflineError.noPendingRequest) { try fixture.activator.importBundle(bundle) }
    }

    @Test("a bundle that answers another request is nonceMismatch")
    func otherRequest() throws {
        let fixture = try OfflineFixture()
        let first = try fixture.activator.createRequest(.activate)
        let stale = try fixture.answer(first)
        try fixture.activator.discardPending()
        _ = try fixture.activator.createRequest(.activate)
        #expect(throws: TamgaOfflineError.nonceMismatch) { try fixture.activator.importBundle(stale) }
    }

    @Test("a bundle with the right nonce but another digest is nonceMismatch")
    func wrongDigest() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let bundle = try fixture.answer(request) { $0.requestDigest = String(repeating: "0", count: 64) }
        #expect(throws: TamgaOfflineError.nonceMismatch) { try fixture.activator.importBundle(bundle) }
    }

    @Test("a renewal answered by an activate bundle is nonceMismatch")
    func wrongKind() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        let renewal = try fixture.activator.createRequest(.renew)
        let bundle = try fixture.answer(renewal) { $0.kind = "activate" }
        #expect(throws: TamgaOfflineError.nonceMismatch) { try fixture.activator.importBundle(bundle) }
    }

    @Test("a bundle issued more than five minutes before its request cannot be its answer")
    func issuedBeforeTheRequest() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let old = try fixture.answer(request, issuedAt: fixture.clock.now - 301)
        #expect(throws: TamgaOfflineError.nonceMismatch) { try fixture.activator.importBundle(old) }
        let edge = try fixture.answer(request, issuedAt: fixture.clock.now - 300)
        #expect(try fixture.activator.importBundle(edge).bundle.kind == .activate)
    }

    @Test("a renewal that is not newer than the installed bundle is bundleOutdated")
    func outdatedRenewal() throws {
        let fixture = try OfflineFixture()
        let installed = try fixture.activate()
        let renewal = try fixture.activator.createRequest(.renew)
        let same = try fixture.answer(renewal, issuedAt: installed.bundle.issuedAt)
        #expect(throws: TamgaOfflineError.bundleOutdated) { try fixture.activator.importBundle(same) }
        let older = try fixture.answer(renewal, issuedAt: installed.bundle.issuedAt - 10)
        #expect(throws: TamgaOfflineError.bundleOutdated) { try fixture.activator.importBundle(older) }
    }

    @Test("a renewal for another machine is bundleOutdated")
    func renewalForAnotherMachine() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        fixture.clock.advance(60)
        let renewal = try fixture.activator.createRequest(.renew)
        let other = try fixture.answer(renewal) { $0.machineId = "01936f3e-0000-7000-8000-00000000e999" }
        #expect(throws: TamgaOfflineError.bundleOutdated) { try fixture.activator.importBundle(other) }
    }

    @Test("a bundle for another product, account, fingerprint or licence is refused with the matching error")
    func foreignBundles() throws {
        let fixture = try OfflineFixture(configure: { $0.licenseId = OfflineFixture.licenseId })
        let request = try fixture.activator.createRequest(.activate)
        let product = try fixture.answer(request) { $0.productId = "01936f3e-0000-7000-8000-00000000d999" }
        #expect(throws: TamgaOfflineError.bundleInvalid) { try fixture.activator.importBundle(product) }
        let fingerprint = try fixture.answer(request) { $0.fingerprint = "another-device" }
        #expect(throws: TamgaCheckoutError.fingerprintMismatch) { try fixture.activator.importBundle(fingerprint) }
        let account = try fixture.answer(request) { $0.accountId = "01936f3e-0000-7000-8000-00000000a999" }
        #expect(throws: TamgaOfflineError.bundleInvalid) { try fixture.activator.importBundle(account) }
        let licence = try fixture.answer(request) { $0.licenseId = "01936f3e-0000-7000-8000-00000000b999" }
        #expect(throws: TamgaCheckoutError.self) { try fixture.activator.importBundle(licence) }
        #expect(try fixture.activator.status().state == .pending)
    }

    @Test("a validly signed bundle of an unknown kind is bundleInvalid (A37)")
    func unknownKind() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        for kind in ["deactivate", "teleport", ""] {
            let bundle = try fixture.answer(request) { $0.kind = kind }
            #expect(throws: TamgaOfflineError.bundleInvalid, "\(kind)") { try fixture.activator.importBundle(bundle) }
        }
        #expect(try fixture.activator.status().state == .pending)
    }

    @Test("unencrypted inner files are refused")
    func plainFiles() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let bundle = try fixture.answer(request) { $0.plainFiles = true }
        #expect(throws: TamgaCheckoutError.self) { try fixture.activator.importBundle(bundle) }
        #expect(try fixture.activator.status().state == .pending)
    }

    @Test("files that name other ids than the envelope are bundleInvalid")
    func envelopeAgreesWithFiles() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let machine = try fixture.answer(request) { spec in
            spec.customizeMachine = { $0.id = "01936f3e-0000-7000-8000-00000000e998" }
        }
        #expect(throws: TamgaOfflineError.bundleInvalid) { try fixture.activator.importBundle(machine) }
    }

    @Test("an envelope expiry that is not the machine file's is bundleInvalid")
    func expiryAgreesWithFiles() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let other = fixture.clock.now + 30 * 24 * 3600 + 100
        let bundle = try fixture.answer(request) { spec in
            spec.customizeMachine = { $0.claims.expiresAt = other }
        }
        #expect(throws: TamgaOfflineError.bundleInvalid) { try fixture.activator.importBundle(bundle) }
    }

    @Test("a bundle signed by a retired key is refused on import and accepted once installed")
    func retiredKey() throws {
        let retired = try TestSigningKey()
        let fixture = try OfflineFixture(signer: retired, extraKeys: [])
        let request = try fixture.activator.createRequest(.activate)
        let bundle = try fixture.answer(request)

        let rotated = try TestSigningKey()
        let verifyOnly = try fixture.restarted { config in
            config.trustedKeys = [rotated.signingKey, retired.signingKey(status: "retired")]
        }
        #expect(throws: TamgaOfflineError.bundleInvalid) { try verifyOnly.importBundle(bundle) }

        // Installed under the live key, then the account rotates: the same bundle still verifies.
        _ = try fixture.activator.importBundle(bundle)
        let afterRotation = try fixture.restarted { config in
            config.trustedKeys = [rotated.signingKey, retired.signingKey(status: "retired")]
        }
        #expect(try afterRotation.verifyInstalled().bundle.kind == .activate)
    }

    @Test("keys built with the public constructor and a retired status import nothing and still verify")
    func retiredViaPublicConstructor() throws {
        let retired = try TestSigningKey()
        let rotated = try TestSigningKey()
        let fixture = try OfflineFixture(signer: retired)
        let request = try fixture.activator.createRequest(.activate)
        let bundle = try fixture.answer(request)
        let keys = [
            TamgaSigningKey.mlDsa87(publicKey: rotated.publicKeyBase64),
            TamgaSigningKey.mlDsa87(publicKey: retired.publicKeyBase64, status: "retired")
        ]
        let rotatedActivator = try fixture.restarted { $0.trustedKeys = keys }
        #expect(throws: TamgaOfflineError.bundleInvalid) { try rotatedActivator.importBundle(bundle) }
        _ = try fixture.activator.importBundle(bundle)
        #expect(try fixture.restarted { $0.trustedKeys = keys }.verifyInstalled().bundle.kind == .activate)
    }

    @Test("a bundle that is not in the PEM armour or not signed by a trusted key is bundleInvalid")
    func opaqueFailures() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let stranger = try TestSigningKey()
        let foreign = try stranger.offlineBundle(TestOfflineBundleSpec(request: request.text))
        let valid = try fixture.answer(request)
        let inputs = [
            "", "not a bundle", foreign, String(valid.dropLast(30)),
            valid.replacingOccurrences(of: "BEGIN TAMGA OFFLINE BUNDLE", with: "BEGIN LICENSE FILE")
        ]
        for text in inputs {
            #expect(throws: TamgaOfflineError.bundleInvalid) { try fixture.activator.importBundle(text) }
        }
        #expect(try fixture.activator.importBundle(valid).bundle.kind == .activate)
    }

    @Test("a wrong alg, even with a good signature, is bundleInvalid")
    func wrongAlg() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        for alg in ["aes-256-gcm+ml-dsa-87", "", "BASE64+ML-DSA-87"] {
            let bundle = try fixture.answer(request) { $0.alg = alg }
            #expect(throws: TamgaOfflineError.bundleInvalid) { try fixture.activator.importBundle(bundle) }
        }
    }

    @Test("a bundle issued after the system time is fileNotYetValid, a minute of skew is allowed")
    func futureBundle() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let ahead = try fixture.answer(request, issuedAt: fixture.clock.now + 61)
        #expect(throws: TamgaCheckoutError.self) { try fixture.activator.importBundle(ahead) }
        let edge = try fixture.answer(request, issuedAt: fixture.clock.now + 60)
        let imported = try fixture.activator.importBundle(edge)
        #expect(imported.bundle.issuedAt == fixture.clock.now + 60)
    }

    @Test("an expired bundle is refused on import and a nearly expired one verifies until it lapses")
    func expiry() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        fixture.clock.advance(1000)
        let lapsed = try fixture.answer(request, issuedAt: fixture.clock.now - 1000, ttl: 900)
        #expect(throws: TamgaCheckoutError.self) { try fixture.activator.importBundle(lapsed) }
        _ = try fixture.activator.importBundle(fixture.answer(request, ttl: 100))
        fixture.clock.advance(50)
        _ = try fixture.activator.verifyInstalled()
        fixture.clock.advance(150)
        #expect(throws: TamgaCheckoutError.self) { try fixture.activator.verifyInstalled() }
    }
}
