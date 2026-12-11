import Foundation
import Tamga
import TamgaTesting
import Testing

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

@Suite("TamgaTesting: proofs and signed replies verify through the public verifiers")
struct ProofAndResponseTests {
    let key: TestSigningKey

    init() throws {
        key = try TestSigningKey()
    }

    // MARK: Offline proof v3

    private func expectation(_ payload: TestProofPayload) -> ProofV3Expectation {
        ProofV3Expectation(
            accountId: payload.accountId, machineId: payload.machineId, fingerprint: payload.fingerprint,
            licenseId: payload.licenseId, productId: payload.productId, dataset: payload.dataset)
    }

    @Test("a default proof verifies and exposes the signed licence, machine and dataset")
    func proof() throws {
        let payload = TestProofPayload(
            licenseExpiry: Date(timeIntervalSince1970: 4_102_444_800),
            dataset: .object(["nonce": .string("verifier-nonce-123")]))
        let proof = try key.offlineProof(payload)
        #expect(proof.hasPrefix("v3."))
        #expect(proof.split(separator: ".").count == 3)

        let verified = try MachineProof.verifyV3(
            proof, signingKeys: [key.signingKey], expected: expectation(payload),
            maxAge: .seconds(60), now: payload.issuedAt + 5)
        #expect(verified.accountId == payload.accountId)
        #expect(verified.licenseId == payload.licenseId)
        #expect(verified.policyId == payload.policyId)
        #expect(verified.productId == payload.productId)
        #expect(verified.machineId == payload.machineId)
        #expect(verified.fingerprint == payload.fingerprint)
        #expect(verified.licenseStatus == "ACTIVE")
        #expect(verified.licenseExpiry == "2100-01-01T00:00:00.000Z")
        #expect(verified.suspended == false)
        #expect(verified.keyId == key.kid)
        #expect(verified.issuedAt == payload.issuedAt)
        #expect(verified.dataset == payload.dataset)
    }

    @Test("a proof for a licence that never expires writes a null expiry")
    func proofWithoutExpiry() throws {
        let payload = TestProofPayload()
        let verified = try MachineProof.verifyV3(
            key.offlineProof(payload), signingKeys: [key.signingKey], expected: expectation(payload),
            maxAge: .unlimited, now: payload.issuedAt)
        #expect(verified.licenseExpiry == nil)
    }

    @Test("proof fields are overridable: a suspended licence, another dataset, a stale issue time")
    func proofOverrides() throws {
        let suspended = TestProofPayload(suspended: true)
        #expect(throws: TamgaCheckoutError.self) {
            try MachineProof.verifyV3(
                key.offlineProof(suspended), signingKeys: [key.signingKey], expected: expectation(suspended),
                maxAge: .unlimited, now: suspended.issuedAt)
        }

        let payload = TestProofPayload(dataset: .object(["nonce": .string("a")]), issuedAt: 1_767_225_600)
        var other = expectation(payload)
        other.dataset = .object(["nonce": .string("b")])
        #expect(throws: TamgaCheckoutError.proofMismatch("dataset")) {
            try MachineProof.verifyV3(
                key.offlineProof(payload), signingKeys: [key.signingKey], expected: other,
                maxAge: .unlimited, now: payload.issuedAt)
        }
        #expect(throws: TamgaCheckoutError.proofTooOld(issuedAt: payload.issuedAt)) {
            try MachineProof.verifyV3(
                key.offlineProof(payload), signingKeys: [key.signingKey], expected: expectation(payload),
                maxAge: .seconds(60), now: payload.issuedAt + 3600)
        }
    }

    @Test("a proof payload with a version other than 3 is refused")
    func proofVersion() throws {
        let payload = TestProofPayload(version: 2)
        #expect(throws: TamgaCheckoutError.self) {
            try MachineProof.verifyV3(
                key.offlineProof(payload), signingKeys: [key.signingKey], expected: expectation(payload),
                maxAge: .unlimited, now: payload.issuedAt)
        }
    }

    @Test("a raw proof payload is signed byte for byte")
    func rawProof() throws {
        let payload = TestProofPayload()
        let json = try payload.json(signedBy: key)
        let verified = try MachineProof.verifyV3(
            key.offlineProof(rawPayload: json), signingKeys: [key.signingKey],
            expected: expectation(payload), maxAge: .unlimited, now: payload.issuedAt)
        #expect(verified.rawPayload == json)
    }

    @Test("the proof payload is written in the server's field order")
    func proofFieldOrder() throws {
        let json = try #require(String(data: TestProofPayload().json(signedBy: key), encoding: .utf8))
        let order = ["\"v\":", "\"iat\":", "\"kid\":", "\"account\":", "\"license\":", "\"machine\":", "\"dataset\":"]
        let positions = order.map { json.range(of: $0)?.lowerBound }
        #expect(positions.allSatisfy { $0 != nil })
        #expect(positions.compactMap { $0 }.sorted() == positions.compactMap { $0 })
    }

    // MARK: Signed validation replies

    private func client(
        keys: [TamgaSigningKey], signer: TestSigningKey, body: @escaping @Sendable () throws -> Data = {
            try TestValidationPayload().json()
        }
    ) -> TamgaClient {
        TamgaClient(
            accountId: "01936f3e-0000-7000-8000-00000000a001", auth: .licenseKey(Fixtures.licenseKey),
            host: "https://api.example.test", maxRetries: 0,
            performer: RespondingPerformer { request in
                try signer.signedValidationResponse(body: try body(), for: request)
            },
            productId: Fixtures.productId,
            responseSigning: ResponseSigning(keySet: keys, require: true))
    }

    @Test("a signed reply verifies in a TamgaClient that requires signatures")
    func signedReplyVerifies() async throws {
        let result = try await client(keys: [key.signingKey], signer: key).validateByKey(Fixtures.licenseKey)
        #expect(result.isValid)
        #expect(result.meta.code.wireValue == "VALID")
        #expect(result.license.productId == Fixtures.productId)
    }

    @Test("a reply to a validate-by-id request, which carries another body, verifies too")
    func signedReplyForOtherRoute() async throws {
        let result = try await client(keys: [key.signingKey], signer: key)
            .validateById("01936f3e-0000-7000-8000-00000000b001")
        #expect(result.isValid)
    }

    @Test("an invalid verdict is carried and signed like a valid one")
    func signedInvalidVerdict() async throws {
        let body = try TestValidationPayload(valid: false, code: "EXPIRED", detail: "is expired").json()
        let result = try await client(keys: [key.signingKey], signer: key, body: { body })
            .validateByKey(Fixtures.licenseKey)
        #expect(!result.isValid)
        #expect(result.meta.code.wireValue == "EXPIRED")
    }

    @Test("a reply signed by another key is refused, and so is one signed by a retired key")
    func signedReplyKeyChecks() async throws {
        let other = try TestSigningKey()
        await #expect(throws: TamgaError.self) {
            try await client(keys: [key.signingKey], signer: other).validateByKey(Fixtures.licenseKey)
        }
        // The verifier accepts only a live key for a reply, files and proofs excepted.
        let rotated = TestSigningKey.keySet(current: other, retired: [key])
        await #expect(throws: TamgaError.self) {
            try await client(keys: rotated, signer: key).validateByKey(Fixtures.licenseKey)
        }
        let result = try await client(keys: rotated, signer: other).validateByKey(Fixtures.licenseKey)
        #expect(result.isValid)
    }

    /// A reply to the request the client sent, signed with one component altered.
    private func tamperedClient(
        nonce: String? = nil, path: String? = nil, dropRequestBody: Bool = false
    ) -> TamgaClient {
        let signer = key
        return TamgaClient(
            accountId: "01936f3e-0000-7000-8000-00000000a001", auth: .licenseKey(Fixtures.licenseKey),
            host: "https://api.example.test", maxRetries: 0,
            performer: RespondingPerformer { request in
                let header = request.value(forHTTPHeaderField: "Tamga-Accept-Signature") ?? ""
                let sentNonce = header.components(separatedBy: "nonce=\"").last?
                    .replacingOccurrences(of: "\"", with: "") ?? ""
                return try signer.signedValidationResponse(
                    body: try TestValidationPayload().json(), nonce: nonce ?? sentNonce, method: "POST",
                    path: path ?? "/v1/accounts/01936f3e-0000-7000-8000-00000000a001/licenses/actions/validate-key",
                    requestBody: dropRequestBody ? nil : request.httpBody)
            },
            responseSigning: ResponseSigning(keySet: [key.signingKey], require: true))
    }

    private func failedStep(_ client: TamgaClient) async -> String? {
        do {
            _ = try await client.validateByKey(Fixtures.licenseKey)
            return nil
        } catch TamgaError.responseSignatureInvalid(let reason) {
            return reason
        } catch {
            return "unexpected: \(error)"
        }
    }

    @Test("the nonce, the path and the request body are bound into the signature")
    func signatureIsBoundToTheRequest() async throws {
        // Control: reconstructing the request by hand verifies, so each failure
        // below is down to the one component that was changed.
        #expect(await failedStep(tamperedClient()) == nil)
        let staleNonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        #expect(await failedStep(tamperedClient(nonce: staleNonce))?.hasSuffix("(nonce)") == true)
        #expect(await failedStep(tamperedClient(path: "/v1/somewhere/else"))?.hasSuffix("(signature)") == true)
        #expect(await failedStep(tamperedClient(dropRequestBody: true))?.hasSuffix("(form)") == true)
    }

    @Test("a signed reply needs a request that asked for one")
    func signedReplyNeedsAcceptHeader() throws {
        var request = URLRequest(url: try #require(URL(string: "https://api.example.test/v1/accounts/a/licenses")))
        request.httpMethod = "GET"
        #expect(throws: TestSignerError.self) {
            try key.signedValidationResponse(body: Data("{}".utf8), for: request)
        }
        #expect(throws: TestSignerError.self) {
            try key.signedValidationResponse(body: Data("{}".utf8), nonce: "short", path: "/v1/x")
        }
    }
}
