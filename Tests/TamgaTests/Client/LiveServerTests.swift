import Foundation
import Testing

@testable import Tamga

/// Where the live group runs. It needs a server, so it is off unless all three are set.
private enum LiveServer {
    static let url = value("TAMGA_TEST_URL")
    static let account = value("TAMGA_TEST_ACCOUNT")
    static let licenseKey = value("TAMGA_TEST_LICENSE_KEY")
    static var isConfigured: Bool { url != nil && account != nil && licenseKey != nil }

    private static func value(_ name: String) -> String? {
        ProcessInfo.processInfo.environment[name].flatMap { $0.isEmpty ? nil : $0 }
    }
}

@Suite("Live server", .enabled(if: LiveServer.isConfigured, "set TAMGA_TEST_URL, _ACCOUNT and _LICENSE_KEY"))
struct LiveServerTests {
    @Test("activate with an installation identity, two sequenced heartbeats, deactivate")
    func activateHeartbeatDeactivate() async throws {
        let url = try #require(LiveServer.url)
        let account = try #require(LiveServer.account)
        let licenseKey = try #require(LiveServer.licenseKey)
        let client = TamgaClient(accountId: account, auth: .licenseKey(licenseKey), host: url)
        let license = try await client.validateByKey(licenseKey).license
        let identity = try InstallationIdentity(state: OfflineMemoryStateBackend())
        let machine = try await client.createMachine(
            CreateMachineOptions(installationIdentity: identity, licenseId: license.id))

        do {
            #expect(machine.fingerprintStrength == .installation)
            let first = try await client.pingHeartbeat(machineId: machine.id, identity: identity)
            #expect(first.sequence?.status == .enrolled)
            let second = try await client.pingHeartbeat(machineId: machine.id, identity: identity)
            #expect(second.sequence?.status == .ok)
            #expect(second.sequence?.value != first.sequence?.value)
        } catch {
            try await client.deleteMachine(machine.id)
            throw error
        }
        try await client.deleteMachine(machine.id)
    }
}
