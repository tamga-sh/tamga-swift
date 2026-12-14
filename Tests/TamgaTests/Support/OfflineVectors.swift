import Foundation
import Testing

@testable import Tamga

/// Loads the shared offline-activation vectors from the test bundle. They are
/// copied verbatim from tamga-api `tests/fixtures/` (see
/// `Fixtures/Offline/PROVENANCE.md`) and are verify-only: ML-DSA-87 signing is
/// randomised, so never compare a signature this repo produces with one in them.
enum OfflineVectors {
    static func data(_ name: String) throws -> Data {
        guard let url = Bundle.module.url(
            forResource: name, withExtension: "json", subdirectory: "Offline") else {
            throw MachineFileFixture.FixtureError.malformed("vector file \(name).json is missing from the test bundle")
        }
        return try Data(contentsOf: url)
    }

    /// A file of the vendored fixtures, `name.ext` inside `Fixtures/Offline/<directory>`.
    static func file(_ name: String, _ ext: String, in directory: String) throws -> Data {
        guard let url = Bundle.module.url(forResource: name, withExtension: ext, subdirectory: directory) else {
            throw MachineFileFixture.FixtureError.malformed("fixture \(directory)/\(name).\(ext) is missing")
        }
        return try Data(contentsOf: url)
    }

    static func decode<T: Decodable>(_ type: T.Type, _ name: String) throws -> T {
        try JSONDecoder().decode(type, from: data(name))
    }
}

// MARK: - offline-request-v1.json

/// A member of the request `inputs` object, kept as the JSON it came from.
struct RequestVectorInputs: Decodable {
    struct Meta: Decodable {
        let scheme: String
        let source: String?
    }

    struct Machine: Decodable {
        let name: String?
        let hostname: String?
        let platform: String?
        let cores: Int?
        let memory: Int64?
        let disk: Int64?
    }

    let kind: String
    let accountId: String
    let productId: String
    let licenseId: String?
    let machineId: String?
    let fingerprint: String
    let fingerprintMeta: Meta
    let machine: Machine
    let nonce: String
    let iat: Int64
    let sdk: String

    enum CodingKeys: String, CodingKey {
        case kind, fingerprint, machine, nonce, iat, sdk
        case accountId = "account_id"
        case productId = "product_id"
        case licenseId = "license_id"
        case machineId = "machine_id"
        case fingerprintMeta = "fingerprint_meta"
    }
}

struct RequestVectorCase: Decodable {
    let name: String
    let text: String
    let digest: String?
    let expect: String
    let buildExact: Bool?
    let inputs: RequestVectorInputs?

    enum CodingKeys: String, CodingKey {
        case name, text, digest, expect, inputs
        case buildExact = "build_exact"
    }
}

struct RequestVectors: Decodable {
    let now: Int64
    let maxTextBytes: Int
    let cases: [RequestVectorCase]

    enum CodingKeys: String, CodingKey {
        case now, cases
        case maxTextBytes = "max_text_bytes"
    }

    static func load() throws -> RequestVectors {
        try OfflineVectors.decode(RequestVectors.self, "offline-request-v1")
    }
}

// MARK: - offline-bundle-v1.json

struct BundleVectorCase: Decodable {
    let name: String
    let bundle: String
    let expect: String
    let trustedKeys: [String]
    let payload: OfflineBundlePayload?

    var keys: [TamgaSigningKey] { trustedKeys.map { .mlDsa87(publicKey: $0) } }
}

struct BundleVectors: Decodable {
    let licenceKey: String
    let fingerprint: String
    let cases: [BundleVectorCase]

    static func load() throws -> BundleVectors {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(BundleVectors.self, from: OfflineVectors.data("offline-bundle-v1"))
    }

    func named(_ name: String) throws -> BundleVectorCase {
        try #require(cases.first { $0.name == name }, "no vector named \(name)")
    }
}
