import Foundation
import Testing

@testable import Tamga

@Suite("Hardware vectors: activation metadata")
struct HardwareMetadataVectorTests {
    private static let digest = String(repeating: "c", count: 64)

    @Test("the activation metadata is the vector's object, or a usage error naming the reserved key",
          arguments: MetadataCase.all)
    func activationMetadata(_ vector: MetadataCase) throws {
        let options: CreateMachineOptions
        let detected: HardwareFingerprint?
        if vector.input.kind == "detected" {
            let source = try #require(vector.input.source.flatMap(FingerprintSource.init(rawValue:)))
            #expect(source.strength.rawValue == vector.input.strength)
            let fingerprint = HardwareFingerprint(value: Self.digest, source: source)
            detected = fingerprint
            options = CreateMachineOptions(
                hardwareFingerprint: fingerprint, licenseId: "lic", metadata: vector.callerMetadata)
        } else {
            detected = nil
            options = CreateMachineOptions(
                fingerprint: vector.input.value ?? "", licenseId: "lic", metadata: vector.callerMetadata)
        }

        if let expected = vector.expect.metadata {
            #expect(try Self.sentMetadata(options) == expected)
            if let detected { #expect(try detected.metadata(merging: vector.callerMetadata) == expected) }
            if vector.input.kind == "custom" {
                // The custom string never appears in the metadata.
                let encoded = try String(data: JSONEncoder().encode(expected), encoding: .utf8) ?? ""
                #expect(vector.input.value.map { $0.isEmpty || !encoded.contains($0) } ?? true)
            }
        } else {
            #expect(vector.expect.error == "reserved-key")
            #expect(throws: HardwareFingerprintMetadataError.reservedKey) { try options.requestBody() }
            if let detected {
                #expect(throws: HardwareFingerprintMetadataError.reservedKey) {
                    try detected.metadata(merging: vector.callerMetadata)
                }
            }
        }
    }

    private static func sentMetadata(_ options: CreateMachineOptions) throws -> [String: JSONValue]? {
        guard case .object(let root) = try options.requestBody(),
              case .object(let data)? = root["data"],
              case .object(let attributes)? = data["attributes"],
              case .object(let metadata)? = attributes["metadata"] else { return nil }
        return metadata
    }

    @Test("the metadata vectors are loaded")
    func loaded() {
        #expect(MetadataCase.all.count > 30)
    }
}
