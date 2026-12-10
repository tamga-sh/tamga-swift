import Crypto
import Foundation
import Testing

@testable import Tamga

/// The signed inner body is read by two parsers (the skew check and the
/// client's model decoder), so it must be strict JSON: a duplicated `ts` or
/// `valid` would otherwise let each read a different value.
@Suite("Signed validation responses: strict inner body")
struct ResponseSigningStrictBodyTests {
    static let key = TestMlDsaKey()

    /// Re-signs a vector case over `body` with a test key, keeping the case's
    /// request, nonce and `created`, as the server would. `keyId` is the
    /// `keyid` the reply names (default: the test key's own).
    static func resign(_ testCase: SignatureVectorCase, body: String, keyId: String? = nil) throws -> String {
        let vectors = try ResponseSignatureVectors.load()
        let input = testCase.response.envelopeSignatureInput
            .replacingOccurrences(of: "keyid=\"\(vectors.kid)\"", with: "keyid=\"\(keyId ?? key.signingKey.kid)\"")
        let digest = { (bytes: Data) in "sha-512=:" + Data(SHA512.hash(data: bytes)).base64EncodedString() + ":" }
        var lines = [
            "\"@status\": \(testCase.response.status)",
            "\"content-digest\": \(digest(Data(body.utf8)))",
            "\"@method\";req: \(testCase.request.method)",
            "\"@path\";req: \(testCase.request.path)"
        ]
        if let sent = testCase.request.body {
            lines.append("\"content-digest\";req: \(digest(Data(sent.utf8)))")
        }
        lines.append("\"@signature-params\": \(input.dropFirst("sig1=".count))")
        let signature = key.sign(Data(lines.joined(separator: "\n").utf8), context: .validationResponse)
        let signed: [String: String] = [
            "body": Data(body.utf8).base64EncodedString(),
            "content_digest": digest(Data(body.utf8)),
            "signature_input": input,
            "signature": "sig1=:\(signature.base64EncodedString()):"
        ]
        let data = try JSONSerialization.data(withJSONObject: ["meta": ["signed": signed]], options: [.sortedKeys])
        return try #require(String(bytes: data, encoding: .utf8))
    }

    static func testCase() throws -> SignatureVectorCase {
        try #require(try ResponseSignatureVectors.load().cases.first { $0.name == "valid_validate_key_with_body" })
    }

    @Test("a re-signed copy of the vector verifies, so the helper signs what the SDK checks")
    func resignedVectorVerifies() async throws {
        let testCase = try Self.testCase()
        let wire = try Self.resign(testCase, body: testCase.response.body)
        let sent = try await ResponseSigningTests.send(testCase, signingKeys: [Self.key.signingKey], wire: wire)
        #expect(sent.error == nil)
        #expect(sent.data == Data(testCase.response.body.utf8))
    }

    /// The signature is genuine and its key is in the set, but the reply
    /// names another `keyid`: the key is chosen by the id computed from its
    /// SPKI, so nothing in the set is tried.
    @Test("a valid signature from a held key fails when the reply names a keyid outside the set")
    func keyIdOutsideTheSetFails() async throws {
        let testCase = try Self.testCase()
        let absent = "0123456789abcdef"
        #expect(Self.key.signingKey.kid != absent)
        let wire = try Self.resign(testCase, body: testCase.response.body, keyId: absent)
        let sent = try await ResponseSigningTests.send(testCase, signingKeys: [Self.key.signingKey], wire: wire)
        ResponseSigningTests.expectInvalid(sent, step: "signature", "keyid outside the set")
    }

    @Test("a correctly signed inner body that is not strict JSON fails at the skew step", arguments: [
        #","meta":{"ts":"2030-01-01T00:00:00.000Z","valid":false}"#,
        #","data":null"#,
        #","n":NaN"#
    ])
    func innerBodyMustBeStrict(insertion: String) async throws {
        let testCase = try Self.testCase()
        let body = String(testCase.response.body.dropLast()) + insertion + "}"
        let wire = try Self.resign(testCase, body: body)
        let sent = try await ResponseSigningTests.send(testCase, signingKeys: [Self.key.signingKey], wire: wire)
        ResponseSigningTests.expectInvalid(sent, step: "skew", insertion)
    }
}

private extension SignatureVectorResponse {
    var envelopeSignatureInput: String {
        (try? EnvelopeEditor.signedMembers(envelope))?["signature_input"] ?? ""
    }
}
