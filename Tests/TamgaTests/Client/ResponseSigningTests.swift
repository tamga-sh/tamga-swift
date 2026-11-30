import Foundation
import Testing

@testable import Tamga

/// The A5 contract against the shared version-2 vectors: 11 cases, the SDK sends
/// each case's `request.body` verbatim and verifies the reply against it.
@Suite("Signed validation responses (shared vectors, version 2)")
struct ResponseSigningTests {
    private func vectors() throws -> ResponseSignatureVectors {
        try VectorFixture.decode(ResponseSignatureVectors.self, "response-signature")
    }

    private func transport(
        _ testCase: SignatureVectorCase, performer: MockPerformer, keys: [String], require: Bool = true
    ) -> Transport {
        let nonce = testCase.nonce
        return Transport(
            performer: performer, host: "https://api.example.test", accountId: testCase.accountId,
            apiVersion: "1.8", otp: nil, userAgent: "test", auth: .licenseKey("lic-abc"), maxRetries: 0,
            responseSigning: ResponseSigning(keySet: keys.map { .ed25519(publicKey: $0) }, require: require),
            nonceGenerator: { nonce })
    }

    struct Sent {
        let data: Data?
        let error: TamgaError?
        let performer: MockPerformer
    }

    /// Sends the case through the real transport and returns the verdict.
    private func send(
        _ testCase: SignatureVectorCase, keys: [String], require: Bool = true
    ) async throws -> Sent {
        let performer = MockPerformer()
        await performer.enqueue(
            status: testCase.response.status, body: testCase.response.body,
            headers: testCase.response.headers)
        let transport = transport(testCase, performer: performer, keys: keys, require: require)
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

    @Test("the file is the version-2 vector set with 11 cases, and the key id matches")
    func fileShape() throws {
        let vectors = try vectors()
        #expect(vectors.version == 2)
        #expect(vectors.cases.count == 11)
        #expect(TamgaSigningKey.ed25519(publicKey: vectors.publicKeyB64).kid == vectors.kid)
    }

    @Test("all 11 vector cases produce exactly the stated outcome and failed step")
    func everyVectorCase() async throws {
        let vectors = try vectors()
        var checked = 0
        for testCase in vectors.cases {
            let outcome = try await send(testCase, keys: [vectors.publicKeyB64])
            checked += 1
            if testCase.outcome.verification == "OK" {
                #expect(outcome.error == nil, "\(testCase.name): \(String(describing: outcome.error))")
                #expect(outcome.data != nil, "\(testCase.name)")
                try await assertScope(testCase, data: outcome.data, vectors: vectors)
            } else {
                guard case .responseSignatureInvalid(let reason)? = outcome.error else {
                    let got = String(describing: outcome.error)
                    Issue.record("\(testCase.name): expected RESPONSE_SIGNATURE_INVALID, got \(got)")
                    continue
                }
                let step = try #require(testCase.outcome.failedStep)
                #expect(reason.contains("(\(step))"), "\(testCase.name): failed at \(reason), expected step \(step)")
                #expect(outcome.data == nil, "\(testCase.name): a failing reply is never returned")
            }
            // The SDK sent the case's accept header, path and body verbatim.
            let request = try #require(await outcome.performer.request(at: 0))
            #expect(request.value(forHTTPHeaderField: "Tamga-Accept-Signature")
                == testCase.request.headers["Tamga-Accept-Signature"], "\(testCase.name)")
            #expect(request.url?.path == testCase.request.path, "\(testCase.name)")
            #expect(request.httpMethod == testCase.request.method, "\(testCase.name)")
            #expect(request.httpBody.flatMap { String(data: $0, encoding: .utf8) } == testCase.request.body,
                    "\(testCase.name)")
        }
        #expect(checked == 11)
    }

    private func assertScope(
        _ testCase: SignatureVectorCase, data: Data?, vectors: ResponseSignatureVectors
    ) async throws {
        guard testCase.request.body != nil, let data else { return }
        let result = TamgaClient.assertScope(
            try TamgaClient.decodeValidation(data), Scope(product: vectors.expectedProductId))
        if let expected = testCase.outcome.clientScopeAssertion {
            #expect(!result.isValid && result.meta.code.wireValue == expected, "\(testCase.name)")
        } else {
            #expect(result.isValid, "\(testCase.name)")
        }
    }

    @Test("a downgrade to the 4-component form, and an unexpected 5-component form, fail at the form step")
    func formIsChosenByWhatWasSent() async throws {
        let vectors = try vectors()
        for name in ["downgrade_4_component_reply_to_request_with_body",
                     "five_component_reply_to_request_without_body"] {
            let testCase = try #require(vectors.cases.first { $0.name == name })
            guard case .responseSignatureInvalid(let reason)? = try await send(
                testCase, keys: [vectors.publicKeyB64]).error else {
                Issue.record("\(name) must fail")
                continue
            }
            #expect(reason.contains("(form)"), "\(name)")
        }
    }

    @Test("the client produces the vectors' request bodies, byte for byte")
    func clientBodiesMatchTheVectors() async throws {
        let vectors = try vectors()
        let scope = Scope(product: vectors.expectedProductId, fingerprint: String(repeating: "f", count: 64))
        let byKeyCase = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let byIdCase = try #require(vectors.cases.first { $0.name == "valid_validate_by_id_with_body" })

        for testCase in [byKeyCase, byIdCase] {
            let performer = MockPerformer()
            await performer.enqueue(
                status: 200, body: testCase.response.body, headers: testCase.response.headers)
            let nonce = testCase.nonce
            let client = TamgaClient.mocked(
                performer, accountId: testCase.accountId,
                responseSigning: ResponseSigning(
                    keySet: [.ed25519(publicKey: vectors.publicKeyB64)], require: true),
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
        let vectors = try vectors()
        let testCase = try #require(vectors.cases.first { $0.name == "valid_quick_validate_no_body_flat_reply" })
        let performer = MockPerformer()
        await performer.enqueue(status: 200, body: testCase.response.body, headers: testCase.response.headers)
        let nonce = testCase.nonce
        let client = TamgaClient.mocked(
            performer, accountId: testCase.accountId,
            responseSigning: ResponseSigning(keySet: [.ed25519(publicKey: vectors.publicKeyB64)], require: true),
            nonce: { nonce })

        let meta = try await client.quickValidate("01936f3e-0000-7000-8000-00000000b001")

        #expect(meta.valid && meta.code == .valid)
        #expect(await performer.request(at: 0)?.httpBody == nil)
    }

    @Test("a key set that does not hold the signing key rejects an otherwise valid reply")
    func wrongKeySet() async throws {
        let vectors = try vectors()
        let testCase = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        guard case .responseSignatureInvalid(let reason)? = try await send(
            testCase, keys: [vectors.otherPublicKeyB64]).error else {
            Issue.record("expected responseSignatureInvalid")
            return
        }
        #expect(reason.contains("(signature)"))
    }

    @Test("an unsigned 2xx reply is RESPONSE_SIGNATURE_MISSING under require, and passes without it")
    func missingSignature() async throws {
        let vectors = try vectors()
        let source = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let unsigned = SignatureVectorCase(
            name: "unsigned", request: source.request,
            response: SignatureVectorResponse(status: 200, body: source.response.body, headers: [:]),
            outcome: source.outcome)

        guard case .responseSignatureMissing? = try await send(unsigned, keys: [vectors.publicKeyB64]).error else {
            Issue.record("expected responseSignatureMissing")
            return
        }
        let lax = try await send(unsigned, keys: [vectors.publicKeyB64], require: false)
        #expect(lax.error == nil && lax.data != nil)
    }

    @Test("require covers 2xx only: an unsigned error reply is the usual typed error")
    func requireDoesNotCoverErrors() async throws {
        let vectors = try vectors()
        let source = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let failure = SignatureVectorCase(
            name: "403", request: source.request,
            response: SignatureVectorResponse(
                status: 403, body: "{\"errors\":[{\"code\":\"FORBIDDEN\"}]}", headers: [:]),
            outcome: source.outcome)
        guard case .api(let error)? = try await send(failure, keys: [vectors.publicKeyB64]).error else {
            Issue.record("expected the API error")
            return
        }
        #expect(error.code == "FORBIDDEN")
    }

    @Test("an error reply that does carry signature headers is still verified")
    func signedErrorReplyIsVerified() async throws {
        let vectors = try vectors()
        let source = try #require(vectors.cases.first { $0.name == "tampered_body_valid_flipped" })
        let failure = SignatureVectorCase(
            name: "403-signed", request: source.request,
            response: SignatureVectorResponse(
                status: 403, body: source.response.body, headers: source.response.headers),
            outcome: source.outcome)
        guard case .responseSignatureInvalid? = try await send(failure, keys: [vectors.publicKeyB64]).error else {
            Issue.record("expected responseSignatureInvalid")
            return
        }
    }

    @Test("a reply with only some of the signature headers is invalid, not missing")
    func partialHeaders() async throws {
        let vectors = try vectors()
        let source = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        var headers = source.response.headers
        headers["Signature"] = nil
        let partial = SignatureVectorCase(
            name: "partial", request: source.request,
            response: SignatureVectorResponse(status: 200, body: source.response.body, headers: headers),
            outcome: source.outcome)
        guard case .responseSignatureInvalid? = try await send(
            partial, keys: [vectors.publicKeyB64], require: false).error else {
            Issue.record("expected responseSignatureInvalid")
            return
        }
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

    @Test("the default nonce is 32 base64url characters and fresh for every request")
    func defaultNonce() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.licenseWithMeta())
        let client = TamgaClient.mocked(
            performer, responseSigning: ResponseSigning(keySet: [], require: false))
        _ = try await client.validateByKey("K")
        _ = try await client.validateByKey("K")

        var nonces: [String] = []
        for index in 0..<2 {
            let header = try #require(await performer.request(at: index)?
                .value(forHTTPHeaderField: "Tamga-Accept-Signature"))
            let nonce = try #require(header.components(separatedBy: "nonce=\"").last?.dropLast())
            #expect(nonce.count == 32)
            #expect(nonce.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" })
            nonces.append(String(nonce))
        }
        #expect(nonces[0] != nonces[1])
    }
}
