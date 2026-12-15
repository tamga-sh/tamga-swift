import Crypto
import Foundation
import Testing

/// The two offline-activation vector files are copies, never products of this
/// repository: pin their hashes so an edited or regenerated copy fails loudly.
@Suite("Offline-activation vectors: provenance")
struct OfflineVectorProvenanceTests {
    private func sha256Hex(_ name: String) throws -> String {
        SHA256.hash(data: try OfflineVectors.data(name)).map { String(format: "%02x", $0) }.joined()
    }

    @Test("offline-request-v1.json is byte-identical to the tamga-api copy it came from")
    func requestVectorsHash() throws {
        #expect(try sha256Hex("offline-request-v1")
            == "94b914ee513ed6fb1640b34ddeaf907e1323cbfbcddf3898b846892807b4315f")
    }

    @Test("offline-bundle-v1.json is byte-identical to the tamga-api copy it came from")
    func bundleVectorsHash() throws {
        #expect(try sha256Hex("offline-bundle-v1")
            == "081d93ee528b37dbcfef91edf20422d23e9e36b64b640211acc18a6fa2643f6e")
    }

    @Test("PROVENANCE.md records the same hashes")
    func provenanceRecordsHashes() throws {
        let url = try #require(Bundle.module.url(
            forResource: "PROVENANCE", withExtension: "md", subdirectory: "Offline"))
        let text = try String(contentsOf: url, encoding: .utf8)
        for name in ["offline-request-v1", "offline-bundle-v1"] {
            #expect(text.contains(try sha256Hex(name)))
        }
    }
}
