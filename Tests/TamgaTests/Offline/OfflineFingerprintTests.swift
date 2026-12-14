import Testing

@testable import Tamga

@Suite("Offline fingerprint provenance")
struct OfflineFingerprintTests {
    @Test("a hardware fingerprint carries the tamga-hw-v1 scheme and the label of its source")
    func hardware() {
        for source in FingerprintSource.allCases {
            let hardware = HardwareFingerprint(value: String(repeating: "a", count: 64), source: source)
            let fingerprint = OfflineFingerprint(hardware)
            #expect(fingerprint.scheme == "tamga-hw-v1")
            #expect(fingerprint.source == source.label)
            #expect(fingerprint.value.count == 64)
        }
    }

    @Test("a custom fingerprint has scheme custom and no source")
    func custom() {
        let fingerprint = OfflineFingerprint(custom: "device-1")
        #expect(fingerprint.scheme == "custom")
        #expect(fingerprint.source == nil)
        #expect(fingerprint.value == "device-1")
    }
}
