import Foundation
import Tamga
import TamgaTesting
import Testing

@Suite("Offline activation: the flow")
struct OfflineFlowTests {
    @Test("activate, verify, renew and deactivate walk the whole life of a seat")
    func fullLifecycle() throws {
        let fixture = try OfflineFixture()
        let activator = fixture.activator
        #expect(try activator.status().state == .none)

        let request = try activator.createRequest(.activate, machine: OfflineMachineInfo(name: "Desk", cores: 8))
        #expect(request.text.hasPrefix("tor1."))
        let pending = try activator.status()
        #expect(pending.state == .pending)
        #expect(pending.pendingKind == .activate)
        #expect(pending.expiresAt == nil)
        #expect(!pending.receiptOutstanding)

        let imported = try activator.importBundle(fixture.answer(request))
        #expect(imported.bundle.kind == .activate)
        #expect(imported.license.license.id == OfflineFixture.licenseId)
        let expiry = try #require(imported.bundle.expiresAt)
        #expect(try activator.status().state == .installed)
        #expect(try activator.status().expiresAt == expiry)
        #expect(try activator.verifyInstalled().bundle.jti == imported.bundle.jti)

        fixture.clock.advance(3600)
        let renewal = try activator.createRequest(.renew)
        let renewed = try activator.importBundle(fixture.answer(renewal))
        #expect(renewed.bundle.kind == .renew)
        #expect(renewed.bundle.jti != imported.bundle.jti)
        #expect(try activator.verifyInstalled().bundle.jti == renewed.bundle.jti)

        let receipt = try activator.createDeactivationReceipt()
        #expect(receipt.kind == .deactivate)
        let released = try activator.status()
        #expect(released.state == .tombstoned)
        #expect(released.pendingKind == nil)
        #expect(released.receiptOutstanding)
        #expect(throws: TamgaOfflineError.stateMissing) { try activator.verifyInstalled() }
    }

    @Test("a request created twice is the same request, byte for byte")
    func createRequestIsIdempotent() throws {
        let fixture = try OfflineFixture()
        let first = try fixture.activator.createRequest(.activate)
        fixture.clock.advance(5)
        let second = try fixture.activator.createRequest(.activate, machine: OfflineMachineInfo(name: "ignored"))
        #expect(second == first)
        #expect(try fixture.activator.pendingRequest() == first)
    }

    @Test("a restart shows the pending request again and the bundle still imports")
    func pendingSurvivesARestart() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        let restarted = try fixture.restarted()
        #expect(try restarted.pendingRequest() == request)
        #expect(try restarted.importBundle(fixture.answer(request)).bundle.kind == .activate)
        #expect(try restarted.verifyInstalled().bundle.licenseId == OfflineFixture.licenseId)
    }

    @Test("the request carries the page URL, the file name and the digest")
    func requestSurface() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        #expect(request.url == "https://console.example.com/\(OfflineFixture.accountId)/activate#r=\(request.text)")
        #expect(request.fileName.hasPrefix("tamga-activate-"))
        #expect(request.fileName.hasSuffix(".req"))
        #expect(String(bytes: request.fileBytes, encoding: .utf8) == request.text + "\n")
        #expect(request.digest.count == 64)
    }

    @Test("pendingRequest with nothing waiting is noPendingRequest, and discardPending clears one")
    func pendingAndDiscard() throws {
        let fixture = try OfflineFixture()
        #expect(throws: TamgaOfflineError.noPendingRequest) { try fixture.activator.pendingRequest() }
        try fixture.activator.discardPending()
        let first = try fixture.activator.createRequest(.activate)
        try fixture.activator.discardPending()
        #expect(throws: TamgaOfflineError.noPendingRequest) { try fixture.activator.pendingRequest() }
        let second = try fixture.activator.createRequest(.activate)
        #expect(second.text != first.text)
    }

    @Test("a request waits 30 days and then expires")
    func pendingExpires() throws {
        let fixture = try OfflineFixture()
        let request = try fixture.activator.createRequest(.activate)
        fixture.clock.advance(30 * 24 * 3600)
        #expect(try fixture.activator.pendingRequest() == request)
        fixture.clock.advance(1)
        #expect(throws: TamgaOfflineError.noPendingRequest) { try fixture.activator.pendingRequest() }
        #expect(try fixture.activator.status().state == .none)
        #expect(throws: TamgaOfflineError.noPendingRequest) {
            try fixture.activator.importBundle(fixture.answer(request, issuedAt: fixture.clock.now))
        }
    }

    @Test("activation is refused while a bundle is installed, and a renewal needs one")
    func installedRules() throws {
        let fixture = try OfflineFixture()
        #expect(throws: TamgaOfflineError.stateMissing) { try fixture.activator.createRequest(.renew) }
        try fixture.activate()
        #expect(throws: TamgaOfflineError.alreadyInstalled) { try fixture.activator.createRequest(.activate) }
    }

    @Test("a deactivation request cannot be built with createRequest")
    func deactivateNeedsItsOwnCall() throws {
        let fixture = try OfflineFixture()
        #expect(throws: TamgaOfflineError.self) { try fixture.activator.createRequest(.deactivate) }
    }

    @Test("a renewal request names the installed licence and machine")
    func renewCarriesIds() throws {
        let fixture = try OfflineFixture()
        let installed = try fixture.activate()
        let renewal = try fixture.activator.createRequest(.renew)
        let object = try Self.payload(of: renewal.text)
        #expect(object["license_id"] as? String == installed.bundle.licenseId)
        #expect(object["machine_id"] as? String == installed.bundle.machineId)
        #expect(object["kind"] as? String == "renew")
    }

    @Test("a pending renewal is dropped when the bundle is deactivated")
    func deactivateDropsPendingRenew() throws {
        let fixture = try OfflineFixture()
        try fixture.activate()
        _ = try fixture.activator.createRequest(.renew)
        _ = try fixture.activator.createDeactivationReceipt()
        #expect(throws: TamgaOfflineError.noPendingRequest) { try fixture.activator.pendingRequest() }
    }

    static func payload(of text: String) throws -> [String: Any] {
        let raw = try #require(Data(base64Encoded: Self.padded(String(text.dropFirst(5)))))
        return try #require(try JSONSerialization.jsonObject(with: raw) as? [String: Any])
    }

    private static func padded(_ base64url: String) -> String {
        let standard = base64url.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        return standard + String(repeating: "=", count: (4 - standard.count % 4) % 4)
    }
}
