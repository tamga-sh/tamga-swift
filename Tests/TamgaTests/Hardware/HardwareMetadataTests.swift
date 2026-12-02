import Foundation
import Testing

@testable import Tamga

@Suite("Activation metadata")
struct HardwareMetadataTests {
    private let hardware = HardwareFingerprint(value: String(repeating: "a", count: 64), source: .bootDiskSerial)

    @Test("a detected fingerprint writes scheme, source and strength under metadata.fingerprint")
    func hardwareMetadata() throws {
        let options = try CreateMachineOptions(
            hardwareFingerprint: hardware, licenseId: "lic", metadata: ["owner": .string("ops")])

        #expect(options.fingerprint == hardware.value)
        #expect(options.metadata == [
            "owner": .string("ops"),
            "fingerprint": .object([
                "scheme": .string("tamga-hw-v1"),
                "source": .string("boot-disk-serial"),
                "strength": .string("hardware")
            ])
        ])
    }

    @Test("a custom fingerprint writes scheme custom")
    func customMetadata() throws {
        let options = try CreateMachineOptions(customFingerprint: "abc", licenseId: "lic")

        #expect(options.metadata == ["fingerprint": .object(["scheme": .string("custom")])])
    }

    @Test("a caller's own fingerprint key is refused, not overwritten")
    func reservedKeyIsRefused() {
        let collision: [String: JSONValue] = ["fingerprint": .string("mine")]

        #expect(throws: HardwareFingerprintMetadataError.reservedKey) {
            try CreateMachineOptions(hardwareFingerprint: hardware, licenseId: "lic", metadata: collision)
        }
        #expect(throws: HardwareFingerprintMetadataError.reservedKey) {
            try CreateMachineOptions(customFingerprint: "abc", licenseId: "lic", metadata: collision)
        }
    }
}
