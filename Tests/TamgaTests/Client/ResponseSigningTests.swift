import Foundation
import Testing

@testable import Tamga

@Suite("Signed validation responses (shared vectors)")
struct ResponseSigningTests {
    private func vectors() throws -> ResponseSignatureVectors {
        try VectorFixture.decode(ResponseSignatureVectors.self, "response-signature")
    }

    struct Outcome {
        let result: ValidationResult?
        let error: TamgaError?
        let performer: MockPerformer
    }

    /// Runs one vector case through a real `TamgaClient` and the mock transport.
    private func run(
        _ testCase: ResponseSignatureVectors.Case, vectors: ResponseSignatureVectors,
        keys: [String]? = nil, require: Bool = true
    ) async throws -> Outcome {
        let segments = testCase.request.path.split(separator: "/").map(String.init)
        let performer = MockPerformer()
        await performer.enqueue(
            status: testCase.response.status, body: testCase.response.body,
            headers: testCase.response.headers)
        let nonce = testCase.nonce
        let client = TamgaClient.mocked(
            performer, accountId: segments[2], productId: vectors.expectedProductId,
            responseSigning: ResponseSigning(
                keySet: (keys ?? [vectors.publicKeyB64]).map { .ed25519(publicKey: $0) },
                require: require),
            nonce: { nonce })
        do {
            let result = segments.last == "validate-key"
                ? try await client.validateByKey("K")
                : try await client.validateById(segments[4])
            return Outcome(result: result, error: nil, performer: performer)
        } catch let error as TamgaError {
            return Outcome(result: nil, error: error, performer: performer)
        }
    }

    @Test("the vector key's id matches the one in the signature inputs")
    func keyId() throws {
        let vectors = try vectors()
        #expect(TamgaSigningKey.ed25519(publicKey: vectors.publicKeyB64).kid == vectors.kid)
    }

    @Test("valid: the reply verifies and is returned, after the request carried the accept header")
    func valid() async throws {
        let vectors = try vectors()
        let testCase = try #require(vectors.cases.first { $0.name == "valid" })
        let outcome = try await run(testCase, vectors: vectors)

        #expect(outcome.error == nil)
        #expect(outcome.result?.meta.code == .valid)
        let request = try #require(await outcome.performer.request(at: 0))
        #expect(request.value(forHTTPHeaderField: "Tamga-Accept-Signature")
            == testCase.request.tamgaAcceptSignature)
        #expect(request.url?.path == testCase.request.path)
    }

    @Test("every tampered, replayed or skewed vector throws RESPONSE_SIGNATURE_INVALID",
          arguments: [
              "tampered_body_valid_flipped", "replayed_with_other_request_nonce",
              "replayed_on_other_path", "created_far_from_meta_ts"
          ])
    func negatives(name: String) async throws {
        let vectors = try vectors()
        let testCase = try #require(vectors.cases.first { $0.name == name })
        let outcome = try await run(testCase, vectors: vectors)

        guard case .responseSignatureInvalid? = outcome.error else {
            Issue.record("\(name): expected responseSignatureInvalid, got \(String(describing: outcome.error))")
            return
        }
        #expect(outcome.result == nil)
    }

    @Test("valid_but_other_product: the signature verifies and the client reports PRODUCT_SCOPE_MISMATCH")
    func validButOtherProduct() async throws {
        let vectors = try vectors()
        let testCase = try #require(vectors.cases.first { $0.name == "valid_but_other_product" })
        let outcome = try await run(testCase, vectors: vectors)

        #expect(outcome.error == nil)
        #expect(outcome.result?.isValid == false)
        #expect(outcome.result?.meta.code == .productScopeMismatch)
    }

    @Test("a key set that does not hold the signing key rejects an otherwise valid reply")
    func wrongKeySet() async throws {
        let vectors = try vectors()
        let testCase = try #require(vectors.cases.first { $0.name == "valid" })
        let outcome = try await run(testCase, vectors: vectors, keys: [vectors.otherPublicKeyB64])
        guard case .responseSignatureInvalid? = outcome.error else {
            Issue.record("expected responseSignatureInvalid")
            return
        }
    }

    @Test("an unsigned reply fails with RESPONSE_SIGNATURE_MISSING under require, and passes without it")
    func missingSignature() async throws {
        let vectors = try vectors()
        var testCase = try #require(vectors.cases.first { $0.name == "valid" })
        testCase = ResponseSignatureVectors.Case(
            name: testCase.name, request: testCase.request,
            response: .init(status: 200, body: testCase.response.body, headers: [:]),
            expect: testCase.expect)

        let strict = try await run(testCase, vectors: vectors, require: true)
        guard case .responseSignatureMissing? = strict.error else {
            Issue.record("expected responseSignatureMissing")
            return
        }
        let lax = try await run(testCase, vectors: vectors, require: false)
        #expect(lax.error == nil)
        #expect(lax.result?.meta.code == .valid)
    }

    @Test("a reply with only some of the signature headers is invalid, not missing")
    func partialHeaders() async throws {
        let vectors = try vectors()
        let source = try #require(vectors.cases.first { $0.name == "valid" })
        var headers = source.response.headers
        headers["Signature"] = nil
        let partial = ResponseSignatureVectors.Case(
            name: "partial", request: source.request,
            response: .init(status: 200, body: source.response.body, headers: headers),
            expect: "")
        let outcome = try await run(partial, vectors: vectors, require: false)
        guard case .responseSignatureInvalid? = outcome.error else {
            Issue.record("expected responseSignatureInvalid")
            return
        }
    }

    @Test("a non-canonical Signature-Input is rejected")
    func nonCanonicalInput() async throws {
        let vectors = try vectors()
        let source = try #require(vectors.cases.first { $0.name == "valid" })
        var headers = source.response.headers
        headers["Signature-Input"] = (headers["Signature-Input"] ?? "") + ";extra=1"
        let altered = ResponseSignatureVectors.Case(
            name: "altered", request: source.request,
            response: .init(status: 200, body: source.response.body, headers: headers), expect: "")
        let outcome = try await run(altered, vectors: vectors)
        guard case .responseSignatureInvalid? = outcome.error else {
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
