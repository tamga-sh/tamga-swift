import Foundation
import Testing

@testable import Tamga

/// The signed-validation contract against the shared version-4 vectors: the SDK
/// sends each case's `request.body` verbatim, receives `response.envelope`, and
/// must reach exactly the stated outcome -- returning `response.body` when it
/// verifies.
@Suite("Signed validation responses (shared vectors, version 4)")
struct ResponseSigningTests {
    static func transport(
        _ testCase: SignatureVectorCase, performer: MockPerformer, keys: [TamgaSigningKey], require: Bool = true
    ) -> Transport {
        let nonce = testCase.nonce
        return Transport(
            performer: performer, host: "https://api.example.test", accountId: testCase.accountId,
            apiVersion: "1.8", otp: nil, userAgent: "test", auth: .licenseKey("lic-abc"), maxRetries: 0,
            responseSigning: ResponseSigning(keySet: keys, require: require),
            nonceGenerator: { nonce })
    }

    struct Sent {
        let data: Data?
        let error: TamgaError?
        let performer: MockPerformer
    }

    /// Sends the case through the real transport, replying with `wire`
    /// (default: the case's envelope), and returns the verdict.
    static func send(
        _ testCase: SignatureVectorCase, keys: [String], require: Bool = true,
        status: Int? = nil, wire: String? = nil, headers: [String: String] = [:]
    ) async throws -> Sent {
        try await send(testCase, signingKeys: keys.map { .mlDsa87(publicKey: $0) }, require: require,
                       status: status, wire: wire, headers: headers)
    }

    static func send(
        _ testCase: SignatureVectorCase, signingKeys: [TamgaSigningKey], require: Bool = true,
        status: Int? = nil, wire: String? = nil, headers: [String: String] = [:]
    ) async throws -> Sent {
        let performer = MockPerformer()
        await performer.enqueue(
            status: status ?? testCase.response.status, body: wire ?? testCase.response.envelope, headers: headers)
        let transport = transport(testCase, performer: performer, keys: signingKeys, require: require)
        do {
            let data: Data
            if let body = testCase.request.body {
                data = try await transport.postJSON(
                    testCase.routeSegments, body: nil, rawBody: Data(body.utf8), signResponse: true)
            } else {
                data = try await transport.getJSON(testCase.routeSegments, signResponse: true)
            }
            return Sent(data: data, error: nil, performer: performer)
        } catch let error as TamgaError {
            return Sent(data: nil, error: error, performer: performer)
        }
    }

    /// Asserts the case failed with `RESPONSE_SIGNATURE_INVALID` at `step`.
    static func expectInvalid(_ sent: Sent, step: String, _ name: String) {
        guard case .responseSignatureInvalid(let reason)? = sent.error else {
            Issue.record(
                "\(name): expected RESPONSE_SIGNATURE_INVALID (\(step)), got \(String(describing: sent.error))")
            return
        }
        #expect(reason.hasSuffix("(\(step))"), "\(name): failed at \(reason), expected step \(step)")
        #expect(sent.data == nil, "\(name): a failing reply is never returned")
    }

    @Test("the file is the version-4 vector set with 11 cases, and the key id matches")
    func fileShape() throws {
        let vectors = try ResponseSignatureVectors.load()
        #expect(vectors.version == 4)
        #expect(vectors.algorithm == "ml-dsa-87")
        #expect(vectors.cases.count == 11)
        #expect(TamgaSigningKey.mlDsa87(publicKey: vectors.publicKeyB64).kid == vectors.kid)
    }

    @Test("every vector case produces exactly the stated outcome and failed step",
          arguments: try ResponseSignatureVectors.load().cases)
    func everyVectorCase(testCase: SignatureVectorCase) async throws {
        let vectors = try ResponseSignatureVectors.load()
        let outcome = try await Self.send(testCase, keys: [vectors.publicKeyB64])
        if testCase.outcome.verification == "OK" {
            #expect(outcome.error == nil, "\(testCase.name): \(String(describing: outcome.error))")
            // What the client decodes is the carried body, not the envelope.
            #expect(outcome.data == Data(testCase.response.body.utf8), "\(testCase.name)")
            try assertScope(testCase, data: outcome.data, vectors: vectors)
        } else {
            #expect(testCase.outcome.verification == "RESPONSE_SIGNATURE_INVALID")
            Self.expectInvalid(outcome, step: try #require(testCase.outcome.failedStep), testCase.name)
        }
        // The SDK sent the case's accept header, path and body verbatim, and no
        // longer asks for the identity coding: the signature lives in the body.
        let request = try #require(await outcome.performer.request(at: 0))
        #expect(request.value(forHTTPHeaderField: "Tamga-Accept-Signature")
            == testCase.request.headers["Tamga-Accept-Signature"])
        #expect(request.value(forHTTPHeaderField: "Accept-Encoding") == nil)
        #expect(request.url?.path == testCase.request.path)
        #expect(request.httpMethod == testCase.request.method)
        #expect(request.httpBody.flatMap { String(data: $0, encoding: .utf8) } == testCase.request.body)
    }

    private func assertScope(
        _ testCase: SignatureVectorCase, data: Data?, vectors: ResponseSignatureVectors
    ) throws {
        guard testCase.request.body != nil, let data else { return }
        let result = TamgaClient.assertScope(
            try TamgaClient.decodeValidation(data), Scope(product: vectors.expectedProductId))
        if let expected = testCase.outcome.clientScopeAssertion {
            #expect(!result.isValid && result.meta.code.wireValue == expected, "\(testCase.name)")
        } else {
            #expect(result.isValid, "\(testCase.name)")
        }
    }

    @Test("a valid reply re-signed under another FIPS 204 context fails at the signature step")
    func wrongContextResponsesAreRejected() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let wrong = try MlDsaVectors.load().wrongContext.validationResponses
        #expect(!wrong.isEmpty)
        for testCase in wrong {
            #expect(testCase.outcome.failedStep == "signature")
            Self.expectInvalid(try await Self.send(testCase, keys: [vectors.publicKeyB64]),
                               step: "signature", testCase.name)
        }
    }

    @Test("the client produces the vectors' request bodies, byte for byte")
    func clientBodiesMatchTheVectors() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let scope = Scope(product: vectors.expectedProductId, fingerprint: String(repeating: "f", count: 64))
        let byKeyCase = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let byIdCase = try #require(vectors.cases.first { $0.name == "valid_validate_by_id_with_body" })

        for testCase in [byKeyCase, byIdCase] {
            let performer = MockPerformer()
            await performer.enqueue(status: 200, body: testCase.response.envelope)
            let nonce = testCase.nonce
            let client = TamgaClient.mocked(
                performer, accountId: testCase.accountId,
                responseSigning: ResponseSigning(
                    keySet: [.mlDsa87(publicKey: vectors.publicKeyB64)], require: true),
                nonce: { nonce })

            let result: ValidationResult
            if testCase.name == byKeyCase.name {
                result = try await client.validateByKey("TAMGA-VECTOR-KEY-0001", scope: scope)
            } else {
                result = try await client.validateById(
                    "01936f3e-0000-7000-8000-00000000b001", options: ValidateOptions(scope: scope))
            }

            #expect(result.meta.code == .valid, "\(testCase.name)")
            #expect(await performer.requestBody(at: 0) == testCase.request.body, "\(testCase.name)")
        }
    }

    @Test("a quick-validate reply is verified against the top-level ts, through the client")
    func quickValidateThroughTheClient() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let testCase = try #require(vectors.cases.first { $0.name == "valid_quick_validate_no_body_flat_reply" })
        let performer = MockPerformer()
        await performer.enqueue(status: 200, body: testCase.response.envelope)
        let nonce = testCase.nonce
        let client = TamgaClient.mocked(
            performer, accountId: testCase.accountId,
            responseSigning: ResponseSigning(keySet: [.mlDsa87(publicKey: vectors.publicKeyB64)], require: true),
            nonce: { nonce })

        let meta = try await client.quickValidate("01936f3e-0000-7000-8000-00000000b001")

        #expect(meta.valid && meta.code == .valid)
        #expect(await performer.request(at: 0)?.httpBody == nil)
    }

    @Test("a key set that does not hold the signing key rejects an otherwise valid reply")
    func wrongKeySet() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let testCase = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        Self.expectInvalid(try await Self.send(testCase, keys: [vectors.otherPublicKeyB64]),
                           step: "signature", "other key")
        Self.expectInvalid(try await Self.send(testCase, keys: []), step: "signature", "empty key set")
    }

    /// The right public key under another `kid` is not tried: verification uses
    /// the key the reply names, never "whichever key in the set verifies".
    @Test("only the key whose kid equals the reply's keyid is used")
    func onlyTheNamedKeyIsTried() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let testCase = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let sameBytesOtherAlgorithm = TamgaSigningKey(
            kid: vectors.kid, algorithm: "ecdsa_p384", publicKey: vectors.publicKeyB64)
        Self.expectInvalid(try await Self.send(testCase, signingKeys: [sameBytesOtherAlgorithm]),
                           step: "signature", "relabelled algorithm")

        // The named key under another label still verifies: the match is on
        // the kid computed from the key, not on the label.
        let relabelled = TamgaSigningKey(kid: "label", publicKey: vectors.publicKeyB64)
        let other = TamgaSigningKey.mlDsa87(publicKey: vectors.otherPublicKeyB64)
        let sent = try await Self.send(testCase, signingKeys: [other, relabelled])
        #expect(sent.error == nil)
    }

    /// A reply is live, so the server signs it with its active key. A retired
    /// key -- possibly the very key that was rotated out after a leak -- never
    /// verifies one, even though files and proofs still verify under it.
    @Test("a retired key never verifies a signed reply")
    func retiredKeyIsSkipped() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let testCase = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let retired = TamgaSigningKey(kid: vectors.kid, publicKey: vectors.publicKeyB64,
                                      status: TamgaSigningKey.retiredStatus)
        Self.expectInvalid(try await Self.send(testCase, signingKeys: [retired]),
                           step: "signature", "retired key")
    }

    /// The live check is an allowlist: a key with no status, or a status
    /// other than exactly "active", never verifies a reply.
    @Test("a key whose status is not exactly active never verifies a signed reply",
          arguments: ["", "Active", "unknown"])
    func nonLiveStatusIsSkipped(status: String) async throws {
        let vectors = try ResponseSignatureVectors.load()
        let testCase = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let key = TamgaSigningKey(kid: vectors.kid, publicKey: vectors.publicKeyB64, status: status)
        Self.expectInvalid(try await Self.send(testCase, signingKeys: [key]),
                           step: "signature", status.debugDescription)
        let live = TamgaSigningKey(kid: vectors.kid, publicKey: vectors.publicKeyB64)
        #expect(try await Self.send(testCase, signingKeys: [live]).error == nil)
    }

    @Test("a signature that is not exactly 4627 bytes fails at the signature step",
          arguments: [64, 4626, 4628])
    func wrongSignatureLength(length: Int) async throws {
        let vectors = try ResponseSignatureVectors.load()
        let testCase = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let wire = try EnvelopeEditor.replacing(
            testCase.response.envelope, member: "signature",
            with: "sig1=:" + Data(count: length).base64EncodedString() + ":")
        Self.expectInvalid(try await Self.send(testCase, keys: [vectors.publicKeyB64], wire: wire),
                           step: "signature", "\(length) bytes")
    }

    @Test("an unsigned 2xx reply is RESPONSE_SIGNATURE_MISSING under require, and passes without it")
    func missingSignature() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let source = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })

        let strict = try await Self.send(source, keys: [vectors.publicKeyB64], wire: source.response.body)
        guard case .responseSignatureMissing? = strict.error else {
            Issue.record("expected responseSignatureMissing, got \(String(describing: strict.error))")
            return
        }
        let lax = try await Self.send(source, keys: [vectors.publicKeyB64], require: false, wire: source.response.body)
        #expect(lax.error == nil && lax.data == Data(source.response.body.utf8))
    }

    /// Signature headers are not part of the contract any more; a reply that
    /// carries them but no envelope is unsigned.
    @Test("signature headers without an envelope do not count as a signature")
    func headersAreNotASignature() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let source = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let sent = try await Self.send(
            source, keys: [vectors.publicKeyB64], wire: source.response.body,
            headers: ["Signature": "sig1=:AAAA:", "Signature-Input": "sig1=()", "Content-Digest": "sha-512=:AA==:"])
        guard case .responseSignatureMissing? = sent.error else {
            Issue.record("expected responseSignatureMissing")
            return
        }
    }

    @Test("a content-coded reply verifies: the transport hands over the decoded envelope")
    func contentCodingIsAllowed() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let source = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let sent = try await Self.send(source, keys: [vectors.publicKeyB64], headers: ["Content-Encoding": "gzip"])
        #expect(sent.error == nil)
        #expect(sent.data == Data(source.response.body.utf8))
    }

    @Test("require covers 2xx only: an unsigned error reply is the usual typed error")
    func requireDoesNotCoverErrors() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let source = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let sent = try await Self.send(
            source, keys: [vectors.publicKeyB64], status: 403, wire: "{\"errors\":[{\"code\":\"FORBIDDEN\"}]}")
        guard case .api(let error)? = sent.error else {
            Issue.record("expected the API error")
            return
        }
        #expect(error.code == "FORBIDDEN")
    }

    @Test("without ResponseSigning no accept header is sent and the reply passes through")
    func notConfigured() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.licenseWithMeta())
        _ = try await TamgaClient.mocked(performer).validateByKey("K")
        #expect(await performer.request(at: 0)?.value(forHTTPHeaderField: "Tamga-Accept-Signature") == nil)
    }

    @Test("only the three validation routes ask for a signature")
    func onlyValidationRoutesSign() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.license)
        let client = TamgaClient.mocked(
            performer, responseSigning: ResponseSigning(keySet: [], require: true))
        _ = try await client.checkIn("lic-1")
        #expect(await performer.request(at: 0)?.value(forHTTPHeaderField: "Tamga-Accept-Signature") == nil)
    }

    @Test("the accept header names ml-dsa-87 and a fresh 32-character base64url nonce")
    func defaultNonce() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.licenseWithMeta())
        await performer.enqueue(body: Fixtures.licenseWithMeta())
        let client = TamgaClient.mocked(
            performer, responseSigning: ResponseSigning(keySet: [], require: false))
        _ = try await client.validateByKey("K")
        _ = try await client.validateByKey("K")

        var nonces: [String] = []
        for index in 0..<2 {
            let header = try #require(await performer.request(at: index)?
                .value(forHTTPHeaderField: "Tamga-Accept-Signature"))
            #expect(header.hasPrefix("algorithm=\"ml-dsa-87\"; nonce=\""))
            let nonce = try #require(header.components(separatedBy: "nonce=\"").last?.dropLast())
            #expect(nonce.count == 32)
            #expect(nonce.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" })
            nonces.append(String(nonce))
        }
        #expect(nonces[0] != nonces[1])
    }
}

/// Rewrites one member of a vector envelope, for negative cases.
enum EnvelopeEditor {
    static func replacing(_ envelope: String, member: String, with value: String) throws -> String {
        let root = try #require(try JSONSerialization.jsonObject(with: Data(envelope.utf8)) as? [String: Any])
        var meta = try #require(root["meta"] as? [String: Any])
        var signed = try #require(meta["signed"] as? [String: Any])
        signed[member] = value
        meta["signed"] = signed
        let data = try JSONSerialization.data(withJSONObject: ["meta": meta], options: [.sortedKeys])
        return try #require(String(bytes: data, encoding: .utf8))
    }

    static func signedMembers(_ envelope: String) throws -> [String: String] {
        let root = try #require(try JSONSerialization.jsonObject(with: Data(envelope.utf8)) as? [String: Any])
        let meta = try #require(root["meta"] as? [String: Any])
        return try #require(meta["signed"] as? [String: String])
    }
}
