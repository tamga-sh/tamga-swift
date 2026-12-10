import Foundation

/// Loads the shared cross-SDK vector files from the test bundle. They are copied
/// verbatim from tamga-api `tests/fixtures/`; ML-DSA-87 signing is hedged, so
/// they are verify-only: never compare a signature this repo produces with one
/// in them.
enum VectorFixture {
    static func data(_ name: String) throws -> Data {
        guard let url = Bundle.module.url(
            forResource: name, withExtension: "json", subdirectory: "Vectors") else {
            throw MachineFileFixture.FixtureError.malformed("vector file \(name).json is missing from the test bundle")
        }
        return try Data(contentsOf: url)
    }

    static func decode<T: Decodable>(_ type: T.Type, _ name: String) throws -> T {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(type, from: data(name))
    }
}

// MARK: - ml_dsa_vectors.json

struct MlDsaVectors: Decodable {
    struct Key: Decodable {
        let publicKeySpkiB64: String
        let privateKeyPkcs8B64: String
        let kid: String
    }

    struct File: Decodable {
        let payloadJson: String
        let certificate: String
        let licenseKey: String?
    }

    struct LicenceFiles: Decodable {
        let plain: File
        let encrypted: File
    }

    struct WrongContext: Decodable {
        let machineFileSignedAsLicenceFile: String
        let licenceFileSignedAsMachineFile: String
        let machineFileSignedWithEmptyContext: String
        let offlineProofs: [String: String]
        let validationResponses: [SignatureVectorCase]
    }

    let version: Int
    let contexts: [String: String]
    let key: Key
    let otherPublicKeySpkiB64: String
    let licenceFile: LicenceFiles
    let machineFile: File
    let wrongContext: WrongContext
    let offlineProof: ProofV3Vectors.Case
    let signedValidation: SignatureVectorCase

    static func load() throws -> MlDsaVectors {
        try VectorFixture.decode(MlDsaVectors.self, "ml_dsa_vectors")
    }
}

// MARK: - offline-proof-v3.json

struct ProofV3Expected: Decodable {
    let accountId: String
    let machineId: String
    let fingerprint: String
    let licenseId: String
    let productId: String
    let dataset: [String: String]
}

struct ProofV3Vectors: Decodable {
    struct Case: Decodable {
        let name: String
        let proof: String
        let expect: String
    }

    let publicKeyB64: String
    let kid: String
    let expected: ProofV3Expected
    let cases: [Case]

    static func load() throws -> ProofV3Vectors {
        try VectorFixture.decode(ProofV3Vectors.self, "offline-proof-v3")
    }
}

// MARK: - response-signature.json

struct SignatureVectorRequest: Decodable {
    let method: String
    let path: String
    /// The exact string the SDK sends, or `nil` for a request without a body.
    let body: String?
    let headers: [String: String]
}

struct SignatureVectorOutcome: Decodable {
    let verification: String
    let failedStep: String?
    let clientScopeAssertion: String?
}

struct SignatureVectorResponse: Decodable {
    let status: Int
    /// The body the envelope carries, as the server would have sent it unsigned.
    let body: String
    /// The signed wire body.
    let envelope: String
}

struct SignatureVectorCase: Decodable, CustomStringConvertible {
    let name: String
    let request: SignatureVectorRequest
    let response: SignatureVectorResponse
    let outcome: SignatureVectorOutcome

    var description: String { name }

    /// The nonce the SDK sends for this case.
    var nonce: String {
        (request.headers["Tamga-Accept-Signature"] ?? "").components(separatedBy: "nonce=\"").last?
            .trimmingCharacters(in: CharacterSet(charactersIn: "\"")) ?? ""
    }

    /// The path segments after `/v1/accounts/{account}`.
    var routeSegments: [String] {
        Array(request.path.split(separator: "/").map(String.init).dropFirst(3))
    }

    var accountId: String {
        request.path.split(separator: "/").map(String.init)[2]
    }
}

struct ResponseSignatureVectors: Decodable {
    let version: Int
    let algorithm: String
    let publicKeyB64: String
    let kid: String
    let otherPublicKeyB64: String
    let expectedProductId: String
    let cases: [SignatureVectorCase]

    static func load() throws -> ResponseSignatureVectors {
        try VectorFixture.decode(ResponseSignatureVectors.self, "response-signature")
    }
}
