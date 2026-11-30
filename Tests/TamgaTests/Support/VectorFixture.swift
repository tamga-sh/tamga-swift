import Foundation

/// Loads the shared cross-SDK vector files from the test bundle.
enum VectorFixture {
    static func data(_ name: String) throws -> Data {
        guard let url = Bundle.module.url(
            forResource: name, withExtension: "json", subdirectory: "Vectors") else {
            throw MachineFileFixture.FixtureError.malformed("vector file \(name).json is missing from the test bundle")
        }
        return try Data(contentsOf: url)
    }

    static func decode<T: Decodable>(_ type: T.Type, _ name: String) throws -> T {
        try JSONDecoder().decode(type, from: data(name))
    }
}

struct ProofV2Expected: Decodable {
    let accountId: String
    let machineId: String
    let fingerprint: String
    let licenseId: String
    let productId: String
    let datasetNonce: String

    private enum CodingKeys: String, CodingKey {
        case accountId = "account_id", machineId = "machine_id", fingerprint
        case licenseId = "license_id", productId = "product_id", dataset
    }

    init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        accountId = try container.decode(String.self, forKey: .accountId)
        machineId = try container.decode(String.self, forKey: .machineId)
        fingerprint = try container.decode(String.self, forKey: .fingerprint)
        licenseId = try container.decode(String.self, forKey: .licenseId)
        productId = try container.decode(String.self, forKey: .productId)
        datasetNonce = try container.decode([String: String].self, forKey: .dataset)["nonce"] ?? ""
    }
}

struct ProofV2Vectors: Decodable {
    struct Case: Decodable {
        let name: String
        let proof: String
        let expect: String
    }

    let publicKeyB64: String
    let kid: String
    let expected: ProofV2Expected
    let cases: [Case]

    private enum CodingKeys: String, CodingKey {
        case publicKeyB64 = "public_key_b64", kid, expected, cases
    }
}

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

    private enum CodingKeys: String, CodingKey {
        case verification
        case failedStep = "failed_step"
        case clientScopeAssertion = "client_scope_assertion"
    }
}

struct SignatureVectorResponse: Decodable {
    let status: Int
    let body: String
    let headers: [String: String]
}

struct SignatureVectorCase: Decodable {
    let name: String
    let request: SignatureVectorRequest
    let response: SignatureVectorResponse
    let outcome: SignatureVectorOutcome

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
    let publicKeyB64: String
    let kid: String
    let otherPublicKeyB64: String
    let expectedProductId: String
    let cases: [SignatureVectorCase]

    private enum CodingKeys: String, CodingKey {
        case version, kid, cases
        case publicKeyB64 = "public_key_b64"
        case otherPublicKeyB64 = "other_public_key_b64"
        case expectedProductId = "expected_product_id"
    }
}
