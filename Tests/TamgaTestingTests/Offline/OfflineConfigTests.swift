import Foundation
import Tamga
import TamgaTesting
import Testing

@Suite("Offline activation: configuration")
struct OfflineConfigTests {
    private func rejects(
        _ configure: (inout OfflineConfig) -> Void, sourceLocation: SourceLocation = #_sourceLocation
    ) {
        #expect(throws: TamgaOfflineError.self, sourceLocation: sourceLocation) {
            try OfflineFixture(configure: configure)
        }
    }

    @Test("an empty or non-ML-DSA key set is refused")
    func keySet() throws {
        rejects { $0.trustedKeys = [] }
        let retiredOnly = try TestSigningKey().signingKey(status: "retired")
        rejects { $0.trustedKeys = [retiredOnly] }
    }

    @Test("ids must be lower-case canonical UUIDs and the licence key must be set")
    func identity() {
        rejects { $0.accountId = "ACCOUNT" }
        rejects { $0.accountId = OfflineFixture.accountId.uppercased() }
        rejects { $0.productId = "" }
        rejects { $0.licenseId = "not-a-uuid" }
        rejects { $0.licenseKey = "" }
    }

    @Test("licence options naming another product or a fixed time are refused")
    func licenseOptions() {
        rejects { $0.licenseOptions.expectedProductId = "01936f3e-0000-7000-8000-00000000d777" }
        rejects { $0.licenseOptions.now = 5 }
    }

    @Test("a fingerprint that breaks the request rules is refused at construction")
    func fingerprint() {
        rejects { $0.fingerprint = OfflineFingerprint(custom: "") }
        rejects { $0.fingerprint = OfflineFingerprint(custom: String(repeating: "x", count: 256)) }
        rejects { $0.fingerprint = OfflineFingerprint(custom: "a\u{0}b") }
    }

    @Test("the page base URL must be a plain http(s) origin and loses trailing slashes")
    func pageBaseURL() throws {
        for bad in ["", "ftp://x.example", "https://", "https://u:p@x.example", "https://x.example?a=1",
                    "https://x.example#f", "console"] {
            rejects { $0.pageBaseURL = bad }
        }
        let fixture = try OfflineFixture(configure: { $0.pageBaseURL = "https://x.example/console//" })
        let request = try fixture.activator.createRequest(.activate)
        #expect(request.url?.hasPrefix("https://x.example/console/\(OfflineFixture.accountId)/activate#r=") == true)
        let none = try OfflineFixture(configure: { $0.pageBaseURL = nil })
        #expect(try none.activator.createRequest(.activate).url == nil)
    }

    @Test("a request states the SDK name and version")
    func sdkMember() throws {
        let fixture = try OfflineFixture()
        let object = try OfflineFlowTests.payload(of: fixture.activator.createRequest(.activate).text)
        let sdk = try #require(object["sdk"] as? String)
        #expect(sdk.hasPrefix("tamga-swift/"))
        #expect(sdk.count > "tamga-swift/".count)
    }

    @Test("a custom fingerprint is scheme custom with no source")
    func customFingerprint() throws {
        let fixture = try OfflineFixture()
        let object = try OfflineFlowTests.payload(of: fixture.activator.createRequest(.activate).text)
        let meta = try #require(object["fingerprint_meta"] as? [String: Any])
        #expect(meta["scheme"] as? String == "custom")
        #expect(meta["source"] == nil)
    }

    @Test("the licence key never shows in a description, a dump or an error")
    func redaction() throws {
        let fixture = try OfflineFixture()
        let config = OfflineFixture.config(
            signer: fixture.signer, clock: fixture.clock, backend: fixture.backend)
        var dumped = ""
        dump(config, to: &dumped)
        dump(fixture.activator, to: &dumped)
        let texts = [
            "\(config)", String(reflecting: config), "\(fixture.activator)", String(reflecting: fixture.activator),
            dumped
        ]
        for text in texts { #expect(!text.contains(OfflineFixture.licenseKey)) }
        let request = try fixture.activator.createRequest(.activate)
        let wrong = try fixture.answer(request) { $0.plainFiles = true }
        do {
            _ = try fixture.activator.importBundle(wrong)
        } catch {
            #expect(!"\(error)".contains(OfflineFixture.licenseKey))
            #expect(!error.localizedDescription.contains(OfflineFixture.licenseKey))
        }
    }

    @Test("every offline error has a cross-SDK code or a plain message, and none leaks a value")
    func errorSurface() {
        let cases: [(TamgaOfflineError, String?)] = [
            (.bundleInvalid, "OFFLINE_BUNDLE_INVALID"), (.noPendingRequest, "OFFLINE_NO_PENDING_REQUEST"),
            (.nonceMismatch, "OFFLINE_NONCE_MISMATCH"), (.bundleOutdated, "OFFLINE_BUNDLE_OUTDATED"),
            (.bundleRevoked, "OFFLINE_BUNDLE_REVOKED"), (.alreadyInstalled, "OFFLINE_ALREADY_INSTALLED"),
            (.receiptLimit, "OFFLINE_RECEIPT_LIMIT"), (.clockRollback(systemNow: 1, highWater: 2), "CLOCK_ROLLBACK"),
            (.stateTampered, "STATE_TAMPERED"), (.stateMissing, "STATE_MISSING"),
            (.requestTooLarge(bytes: 2000), "OFFLINE_REQUEST_TOO_LARGE"),
            (.invalidConfiguration("x"), "OFFLINE_CONFIG_INVALID"), (.stateBackend("y"), nil)
        ]
        for (error, code) in cases {
            #expect(error.code == code)
            let message = error.errorDescription ?? ""
            #expect(!message.isEmpty)
            if let code { #expect(message.hasPrefix(code)) }
        }
    }
}
