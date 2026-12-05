import Foundation
import Testing

@testable import Tamga

/// The server's fingerprint provenance (`tamga-api` 0.5.2): the four read-only
/// machine attributes, the policy minimum and the list filter.
///
/// Every shape is what the server's own serializers emit
/// (`machines/serializer.rs`, `policies/serializer.rs`, `list_machines.rs`),
/// plus the two shapes an SDK must keep decoding: a response from a server that
/// predates the attributes, and a strength level it does not know yet.
@Suite("Server fingerprint provenance")
struct FingerprintProvenanceTests {
    /// A machine response body with `provenance` members spliced into
    /// `attributes` (each with a leading comma, or empty for none).
    private static func machineBody(_ provenance: String) -> String {
        """
        {"data":{"id":"mach-1","type":"machines","attributes":{"fingerprint":"fp-1",\
        "heartbeat_status":"ALIVE"\(provenance)}}}
        """
    }

    private static func provenance(
        scheme: String? = "tamga-hw-v1", source: String? = "permanent-mac",
        strength: String, belowMinimum: Bool = false
    ) -> String {
        let scheme = scheme.map { "\"\($0)\"" } ?? "null"
        let source = source.map { "\"\($0)\"" } ?? "null"
        return """
        ,"fingerprint_scheme":\(scheme),"fingerprint_source":\(source),\
        "fingerprint_strength":"\(strength)","fingerprint_below_minimum":\(belowMinimum)
        """
    }

    private static func getMachine(_ body: String) async throws -> Machine {
        let performer = MockPerformer()
        await performer.enqueue(body: body)
        return try await TamgaClient.mocked(performer).getMachine("mach-1")
    }

    private static func policyBody(_ minimum: String) -> String {
        """
        {"data":{"id":"pol-1","type":"policies","attributes":{"name":"Standard"\(minimum)}}}
        """
    }

    private static func getPolicy(_ body: String) async throws -> Policy {
        let performer = MockPerformer()
        await performer.enqueue(body: body)
        return try await TamgaClient.mocked(performer).getPolicy("pol-1")
    }

    // MARK: Machine

    @Test("a machine carries the server's four provenance attributes")
    func machineCarriesTheAttributes() async throws {
        let machine = try await Self.getMachine(Self.machineBody(
            Self.provenance(strength: "HARDWARE_WEAK", belowMinimum: true)))

        #expect(machine.fingerprintScheme == "tamga-hw-v1")
        #expect(machine.fingerprintSource == "permanent-mac")
        #expect(machine.fingerprintStrength == .hardwareWeak)
        #expect(machine.fingerprintBelowMinimum)
    }

    @Test("every strength level the server stores decodes to its own case")
    func everyLevelDecodes() async throws {
        let levels: [(String, ServerFingerprintStrength)] = [
            ("HARDWARE", .hardware),
            ("HARDWARE_WEAK", .hardwareWeak),
            ("OS_INSTALL", .osInstall),
            ("CUSTOM", .custom),
            ("UNREPORTED", .unreported)
        ]
        for (wire, expected) in levels {
            let machine = try await Self.getMachine(Self.machineBody(
                Self.provenance(scheme: nil, source: nil, strength: wire)))
            #expect(machine.fingerprintStrength == expected, "\(wire)")
            #expect(expected.wireValue == wire, "wireValue is the wire spelling of \(wire)")
        }
    }

    @Test("a response from a server without provenance reads as unreported")
    func olderServerReadsAsUnreported() async throws {
        let machine = try await Self.getMachine(Self.machineBody(""))

        #expect(machine.fingerprintScheme == nil)
        #expect(machine.fingerprintSource == nil)
        #expect(machine.fingerprintStrength == .unreported)
        #expect(!machine.fingerprintBelowMinimum)
    }

    @Test("a level the server adds later keeps its string and does not break the machine")
    func unknownLevelKeepsItsString() async throws {
        let machine = try await Self.getMachine(Self.machineBody(
            Self.provenance(scheme: "tamga-hw-v2", source: "tpm-key", strength: "HARDWARE_ATTESTED")))

        #expect(machine.fingerprintStrength == .unknown("HARDWARE_ATTESTED"))
        #expect(machine.fingerprintStrength.wireValue == "HARDWARE_ATTESTED")
        // The rest of the machine still decoded.
        #expect(machine.fingerprint == "fp-1")
        #expect(machine.heartbeatStatus == .alive)
        #expect(machine.fingerprintSource == "tpm-key")
    }

    @Test("a known level is never mistaken for the unknown case, nor the reverse")
    func knownAndUnknownAreDistinct() {
        #expect(ServerFingerprintStrength(wireValue: "HARDWARE") != .unknown("HARDWARE"))
        #expect(ServerFingerprintStrength(wireValue: "hardware") == .unknown("hardware"))
        #expect(ServerFingerprintStrength(wireValue: nil) == .unreported)
    }

    // MARK: Signed machine file

    private static let now = SignedFileBuilder.issuedAt + 3600

    private func verify(_ spec: SignedFileBuilder.Machine) throws -> Machine {
        let builder = SignedFileBuilder()
        let pem = builder.machineFile(spec)
        return try MachineFile.parse(pem).verifyWithClaims(
            scheme: .ed25519Sign,
            publicKey: builder.privateKey.publicKey.rawRepresentation,
            licenseKey: SignedFileBuilder.licenseKey,
            fingerprint: spec.fingerprint,
            now: Self.now).machine
    }

    @Test("a signed .mach that carries the attributes verifies and reads them")
    func signedMachineFileWithAttributes() throws {
        var spec = SignedFileBuilder.Machine()
        spec.extraAttributes = Self.provenance(strength: "OS_INSTALL", belowMinimum: true)

        let machine = try verify(spec)

        #expect(machine.fingerprintStrength == .osInstall)
        #expect(machine.fingerprintScheme == "tamga-hw-v1")
        #expect(machine.fingerprintBelowMinimum)
    }

    @Test("a signed .mach issued before the attributes verifies and reads as unreported")
    func signedMachineFileWithoutAttributes() throws {
        let machine = try verify(SignedFileBuilder.Machine())

        #expect(machine.fingerprintStrength == .unreported)
        #expect(machine.fingerprintScheme == nil)
        #expect(machine.fingerprintSource == nil)
        #expect(!machine.fingerprintBelowMinimum)
    }

    @Test("a signed .mach with a level this SDK does not know still verifies")
    func signedMachineFileWithUnknownLevel() throws {
        var spec = SignedFileBuilder.Machine()
        spec.extraAttributes = Self.provenance(strength: "HARDWARE_ATTESTED")

        #expect(try verify(spec).fingerprintStrength == .unknown("HARDWARE_ATTESTED"))
    }

    // MARK: Policy

    @Test("a policy without the minimum reads as none")
    func policyAbsentMinimum() async throws {
        #expect(try await Self.getPolicy(Self.policyBody("")).fingerprintMinStrength == nil)
    }

    @Test("a policy with a null minimum reads as none")
    func policyNullMinimum() async throws {
        let policy = try await Self.getPolicy(
            Self.policyBody(#","fingerprint_min_strength":null"#))
        #expect(policy.fingerprintMinStrength == nil)
    }

    @Test("a policy minimum decodes the levels the server stores")
    func policyKnownMinimum() async throws {
        let levels: [(String, ServerFingerprintStrength)] = [
            ("HARDWARE", .hardware), ("HARDWARE_WEAK", .hardwareWeak), ("OS_INSTALL", .osInstall)
        ]
        for (wire, expected) in levels {
            let policy = try await Self.getPolicy(
                Self.policyBody(#","fingerprint_min_strength":"\#(wire)""#))
            #expect(policy.fingerprintMinStrength == expected, "\(wire)")
        }
    }

    @Test("an unknown policy minimum keeps its string and does not break the policy")
    func policyUnknownMinimum() async throws {
        let policy = try await Self.getPolicy(
            Self.policyBody(#","fingerprint_min_strength":"TPM_ATTESTED""#))

        #expect(policy.fingerprintMinStrength == .unknown("TPM_ATTESTED"))
        #expect(policy.name == "Standard")
    }

    // MARK: List filter

    @Test("strengths are sent as one comma-separated filter value")
    func strengthsAreCommaJoined() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: SurfaceFixtures.machineList([]))

        var options = ListMachinesOptions(licenseIds: ["lic-1"])
        options.fingerprintStrengths = [.hardwareWeak, .osInstall, .unknown("NEW_LEVEL")]
        _ = try await TamgaClient.mocked(performer).listMachines(options: options)

        let query = await performer.request(at: 0)?.url?.query ?? ""
        #expect(query.contains("filter%5Bfingerprint_strength%5D=HARDWARE_WEAK,OS_INSTALL,NEW_LEVEL"))
        // One key, never repeated: a repeated key collapses to its last value server-side.
        #expect(query.components(separatedBy: "fingerprint_strength").count == 2)
        #expect(query.contains("filter%5Blicense%5D=lic-1"))
    }

    @Test("an empty strength list sends no parameter")
    func emptyStrengthsSendNothing() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: SurfaceFixtures.machineList([]))

        _ = try await TamgaClient.mocked(performer).listMachines(
            options: ListMachinesOptions(licenseIds: ["lic-1"]))

        let query = await performer.request(at: 0)?.url?.query ?? ""
        #expect(!query.contains("fingerprint_strength"))
    }
}
