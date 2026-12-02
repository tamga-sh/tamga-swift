import Crypto
import Foundation
import Testing

@testable import Tamga

@Suite("Hardware vectors: files and pure functions")
struct HardwareVectorTests {
    // MARK: - Manifest

    @Test("every file of the copy matches MANIFEST.sha256, and the manifest matches FROZEN")
    func manifestIsIntact() throws {
        let manifest = try String(contentsOf: HWVectors.root.appendingPathComponent("MANIFEST.sha256"), encoding: .utf8)
        let entries = manifest.split(separator: "\n").map { line -> (hash: String, path: String) in
            let parts = line.components(separatedBy: "  ")
            return (parts[0], parts.dropFirst().joined(separator: "  "))
        }
        #expect(entries.count == 130)
        for entry in entries {
            let data = try Data(contentsOf: HWVectors.root.appendingPathComponent(entry.path))
            #expect(Self.sha256(data) == entry.hash, "\(entry.path)")
        }
        let frozen = try String(contentsOf: HWVectors.root.appendingPathComponent("FROZEN"), encoding: .utf8)
        let manifestHash = Self.sha256(Data(manifest.utf8))
        #expect(frozen.contains("scheme: tamga-hw-v1"))
        #expect(frozen.contains("manifest_sha256: \(manifestHash)"))
    }

    private static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    @Test("the vector files are loaded and not empty")
    func vectorFilesAreLoaded() {
        #expect((PlaceholderFile.load?.cases.count ?? 0) > 100)
        #expect(NormaliseCase.all.count > 100)
        #expect(UdevCase.all.count > 50)
        #expect(SMBIOSCase.all.count > 150)
        #expect(SMBIOSRawCase.all.count > 30)
        #expect((WindowsBuffersFile.load?.adapters.count ?? 0) > 20)
        #expect(HWVectors.load(HashFile.self, "hardware-fingerprint.json")?.vectors.count ?? 0 > 20)
    }

    // MARK: - The vector hex decoder

    @Test("hex decoding accepts exactly 0-9a-fA-F pairs")
    func hexDecoderAcceptsOnlyHexPairs() {
        #expect(HWVectors.decodeHex("") == [])
        #expect(HWVectors.decodeHex("00ff7F80aB") == [0x00, 0xFF, 0x7F, 0x80, 0xAB])
    }

    /// Removing the odd-length check, or letting `UInt8(_:radix:)` accept a sign, must fail a test.
    /// A death test (`#expect(processExitsWith:)`) is unavailable on iOS, so the decision is a pure function.
    @Test("hex decoding rejects odd lengths, signs, spaces, non-hex and non-ASCII",
          arguments: ["f", "abc", "+f", "-0", "+0-1", "0 ", " 0", "zz", "0g", "0x", "é0", "00\u{0}0", "０１"])
    func hexDecoderRejects(_ bad: String) {
        #expect(HWVectors.decodeHex(bad) == nil, "\(bad.debugDescription)")
    }

    // MARK: - Placeholders

    @Test("is_placeholder gives the vector's verdict", arguments: PlaceholderFile.load?.cases ?? [])
    func placeholderVerdict(_ vector: PlaceholderFile.Case) {
        #expect(HardwarePlaceholder.isPlaceholder(vector.value) == (vector.expect == "placeholder"))
    }

    @Test("the SDK's own placeholder tables equal the canonical lists")
    func placeholderTablesMatchTheCanonicalLists() throws {
        let lists = try #require(PlaceholderFile.load?.lists)
        #expect(HardwarePlaceholder.uuids == lists.uuids)
        #expect(HardwarePlaceholder.strings == lists.strings)
    }

    // MARK: - Normalisation

    @Test("normalisation gives the vector's value or missing", arguments: NormaliseCase.all)
    func normalise(_ vector: NormaliseCase) throws {
        let bytes = vector.inputBytes
        let result: String?
        switch vector.kind {
        case "uuid-bytes":
            let version = try #require(vector.version)
            result = HardwareNormalise.uuid(smbios: HWVectors.bytes(hex: vector.input ?? ""),
                                            version: (version[0], version[1]))
        case "uuid-text": result = HardwareNormalise.uuidText(bytes)
        case "serial", "serial-bytes": result = HardwareNormalise.serial(bytes)
        case "machine-id", "machine-id-bytes": result = HardwareNormalise.machineID(bytes)
        case "mac-text": result = HardwareNormalise.macText(bytes)
        case "mac-bytes": result = HardwareNormalise.macBytes(HWVectors.bytes(hex: vector.input ?? ""))
        default:
            Issue.record("unknown normalise kind \(vector.kind)")
            return
        }
        if let value = vector.expect.value {
            #expect(result == value)
        } else {
            #expect(result == nil)
        }
    }

    // MARK: - udev

    @Test("udev text gives the vector's serial or reason", arguments: UdevCase.all)
    func udevSerial(_ vector: UdevCase) {
        let bytes = vector.textHex.map(HWVectors.bytes(hex:)) ?? Array((vector.text ?? "").utf8)
        let result = UdevText.serial(in: bytes)
        #expect(vector.expect.matches(result), "got \(result.summary)")
    }

    // MARK: - SMBIOS

    @Test("the SMBIOS structure walk gives the vector's three results", arguments: SMBIOSCase.all)
    func smbiosWalk(_ vector: SMBIOSCase) {
        let fields = HardwareSMBIOS.fields(
            version: (vector.version[0], vector.version[1]), table: HWVectors.bytes(hex: vector.tableHex))
        #expect(vector.expect.check(fields).isEmpty, "\(vector.expect.check(fields))")
    }

    @Test("the RawSMBIOSData header and Length bound give the vector's three results", arguments: SMBIOSRawCase.all)
    func smbiosRaw(_ vector: SMBIOSRawCase) {
        let fields = HardwareSMBIOS.fields(raw: HWVectors.bytes(hex: vector.rawHex))
        #expect(vector.expect.check(fields).isEmpty, "\(vector.expect.check(fields))")
    }

    // MARK: - Windows buffers

    @Test("a STORAGE_DEVICE_DESCRIPTOR gives the vector's serial or reason",
          arguments: WindowsBuffersFile.load?.storageDescriptors ?? [])
    func storageDescriptor(_ vector: WindowsDescriptorCase) {
        let result = HardwareWindowsBuffers.storageSerial(HWVectors.bytes(hex: vector.bufferHex))
        #expect(vector.expect.matches(result), "got \(result.summary)")
    }

    @Test("VOLUME_DISK_EXTENTS gives the vector's lowest disk number or missing",
          arguments: WindowsBuffersFile.load?.diskExtents ?? [])
    func diskExtents(_ vector: WindowsExtentsCase) {
        let result = HardwareWindowsBuffers.lowestDiskNumber(HWVectors.bytes(hex: vector.bufferHex))
        #expect(result == vector.expect.diskNumber)
        #expect((vector.expect.reason == "missing") == (result == nil))
    }

    @Test("adapter selection gives the vector's MAC or missing", arguments: WindowsBuffersFile.load?.adapters ?? [])
    func adapterSelection(_ vector: WindowsAdaptersCase) {
        let adapters = vector.adapters.map {
            HardwareWindowsBuffers.Adapter(name: $0.adapterName, ifType: $0.ifType,
                                           address: HWVectors.bytes(hex: $0.physicalAddressHex))
        }
        let result = HardwareWindowsBuffers.adapterMAC(adapters)
        #expect(vector.expect.matches(result), "got \(result.summary)")
    }

    // MARK: - Hash

    @Test("(namespace, source, value) hashes to the vector's fingerprint, and the canonical string matches",
          arguments: HashFile.load?.vectors ?? [])
    func hashVector(_ vector: HashFile.Vector) throws {
        let source = try #require(FingerprintSource(rawValue: vector.source))
        #expect(source.strength.rawValue == vector.strength)
        #expect(HardwareFingerprintHash.isValidNamespace(vector.namespace))
        #expect(HardwareFingerprintHash.compute(
            namespace: vector.namespace, source: source, value: vector.value) == vector.fingerprint)

        let canonical = try TamgaFingerprint.canonical([
            .init(label: "scheme", value: HardwareFingerprint.scheme),
            .init(label: "ns", value: vector.namespace),
            .init(label: "source", value: vector.source),
            .init(label: "value", value: vector.value)
        ])
        #expect(canonical == vector.canonical.replacingOccurrences(of: "<US>", with: "\u{1F}"))
    }

    @Test("an invalid namespace is refused and nothing is hashed or read",
          arguments: HashFile.load?.invalidNamespaces ?? [])
    func invalidNamespace(_ vector: HashFile.Invalid) throws {
        let source = try #require(FingerprintSource(rawValue: vector.source))
        let reader = RecordingReader(answers: [vector.source: VExpect(value: vector.value, reason: nil)])
        let detector = HardwareFingerprintDetector(
            namespace: vector.namespace, platform: .linux, reader: reader).sources([source])

        #expect(throws: HardwareFingerprintError.invalidNamespace) { try detector.detect() }
        #expect(reader.readCount == 0)
        #expect(!HardwareFingerprintHash.isValidNamespace(vector.namespace))
    }
}
