import Foundation
import Testing

@testable import Tamga

@Suite("Activation metadata")
struct HardwareMetadataTests {
    private let hardware = HardwareFingerprint(value: String(repeating: "a", count: 64), source: .bootDiskSerial)

    /// The `metadata` object of the JSON:API body the options would send.
    private func sentMetadata(_ options: CreateMachineOptions) throws -> [String: JSONValue]? {
        guard case .object(let root) = try options.requestBody(),
              case .object(let data)? = root["data"],
              case .object(let attributes)? = data["attributes"],
              case .object(let metadata)? = attributes["metadata"] else { return nil }
        return metadata
    }

    @Test("a detected fingerprint writes scheme, source and strength under metadata.fingerprint")
    func hardwareMetadata() throws {
        let options = CreateMachineOptions(
            hardwareFingerprint: hardware, licenseId: "lic", metadata: ["owner": .string("ops")])

        #expect(options.fingerprint == hardware.value)
        #expect(try sentMetadata(options) == [
            "owner": .string("ops"),
            "fingerprint": .object([
                "scheme": .string("tamga-hw-v1"),
                "source": .string("boot-disk-serial"),
                "strength": .string("hardware")
            ])
        ])
    }

    @Test("the existing string initialiser writes scheme custom")
    func customMetadata() throws {
        let options = CreateMachineOptions(fingerprint: "abc", licenseId: "lic")

        #expect(try sentMetadata(options) == ["fingerprint": .object(["scheme": .string("custom")])])
    }

    @Test("a caller's own top-level fingerprint key is refused, whatever its value", arguments: [
        JSONValue.string("mine"), .null, .object([:]), .bool(false)
    ])
    func reservedKeyIsRefused(value: JSONValue) {
        let collision: [String: JSONValue] = ["fingerprint": value]

        #expect(throws: HardwareFingerprintMetadataError.reservedKey) {
            try CreateMachineOptions(
                hardwareFingerprint: hardware, licenseId: "lic", metadata: collision).requestBody()
        }
        #expect(throws: HardwareFingerprintMetadataError.reservedKey) {
            try CreateMachineOptions(fingerprint: "abc", licenseId: "lic", metadata: collision).requestBody()
        }
    }

    @Test("look-alike keys are not reserved")
    func lookAlikeKeysPass() throws {
        let metadata: [String: JSONValue] = [
            "Fingerprint": .string("a"), "fingerprints": .string("b"),
            "nested": .object(["fingerprint": .string("c")])
        ]
        let sent = try #require(try sentMetadata(
            CreateMachineOptions(fingerprint: "abc", licenseId: "lic", metadata: metadata)))

        #expect(sent["Fingerprint"] == .string("a"))
        #expect(sent["fingerprints"] == .string("b"))
        #expect(sent["nested"] == .object(["fingerprint": .string("c")]))
    }

    @Test("createMachine and activateMachine refuse the reserved key before any request is sent")
    func refusedBeforeTheNetwork() async throws {
        let performer = MockPerformer()
        let client = TamgaClient.mocked(performer)
        let options = CreateMachineOptions(
            fingerprint: "abc", licenseId: "lic", metadata: ["fingerprint": .string("mine")])

        await #expect(throws: HardwareFingerprintMetadataError.reservedKey) {
            _ = try await client.createMachine(options)
        }
        await #expect(throws: HardwareFingerprintMetadataError.reservedKey) {
            _ = try await client.activateMachine(options)
        }
        #expect(await performer.requestCount == 0)
    }

    @Test("building the request body leaves the caller's metadata untouched")
    func callerMetadataIsNotMutated() throws {
        let caller: [String: JSONValue] = ["owner": .string("ops"), "tags": .array([.string("a")])]
        let options = CreateMachineOptions(hardwareFingerprint: hardware, licenseId: "lic", metadata: caller)

        _ = try options.requestBody()
        _ = try hardware.metadata(merging: caller)

        #expect(options.metadata == caller)
        #expect(caller["fingerprint"] == nil)
    }

    @Test("provenance is bound to the value it was made for: editing the fingerprint makes it custom")
    func provenanceDoesNotOutliveTheValue() throws {
        var options = CreateMachineOptions(hardwareFingerprint: hardware, licenseId: "lic")
        #expect(try sentMetadata(options)?["fingerprint"] == FingerprintOrigin.hardware(
            .bootDiskSerial, value: hardware.value).metadataEntry(forFingerprint: hardware.value))

        options.fingerprint = String(repeating: "f", count: 64)

        #expect(try sentMetadata(options) == ["fingerprint": .object(["scheme": .string("custom")])])

        // Putting the original value back restores the hardware claim, because it is true again.
        options.fingerprint = hardware.value
        #expect(try sentMetadata(options)?["fingerprint"]?.schemeName == "tamga-hw-v1")
    }
}

private extension JSONValue {
    var schemeName: String? {
        guard case .object(let fields) = self, case .string(let scheme)? = fields["scheme"] else { return nil }
        return scheme
    }
}
