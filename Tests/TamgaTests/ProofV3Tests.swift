import Foundation
import Testing

@testable import Tamga

@Suite("Offline proof v3 (shared vectors)")
struct ProofV3Tests {
    static let issuedAt: Int64 = 1_764_460_800

    private func expectation(_ vectors: ProofV3Vectors, product: Bool = false) -> ProofV3Expectation {
        let expected = vectors.expected
        return ProofV3Expectation(
            accountId: expected.accountId, machineId: expected.machineId,
            fingerprint: expected.fingerprint, licenseId: expected.licenseId,
            productId: product ? expected.productId : nil,
            dataset: .object(expected.dataset.mapValues { .string($0) }))
    }

    private func verify(
        _ proof: String, vectors: ProofV3Vectors, now: Int64, maxAge: ProofMaxAge = .seconds(86_400),
        product: Bool = false, keys: [TamgaSigningKey]? = nil
    ) -> Result<VerifiedProofV3, any Error> {
        Result {
            try MachineProof.verifyV3(
                proof, signingKeys: keys ?? [.mlDsa87(publicKey: vectors.publicKeyB64)],
                expected: expectation(vectors, product: product), maxAge: maxAge, now: now)
        }
    }

    private func outcome(
        _ name: String, now: Int64, maxAge: ProofMaxAge = .seconds(86_400), product: Bool = false
    ) throws -> Result<VerifiedProofV3, any Error> {
        let vectors = try ProofV3Vectors.load()
        let proof = try #require(vectors.cases.first { $0.name == name }).proof
        return verify(proof, vectors: vectors, now: now, maxAge: maxAge, product: product)
    }

    private func checkoutFailure(_ result: Result<VerifiedProofV3, any Error>) -> TamgaCheckoutError? {
        guard case .failure(let error) = result else { return nil }
        return error as? TamgaCheckoutError
    }

    private func signingKeyFailure(_ result: Result<VerifiedProofV3, any Error>) -> TamgaSigningKeyError? {
        guard case .failure(let error) = result else { return nil }
        return error as? TamgaSigningKeyError
    }

    /// The one signature failure: every key in the vector set was tried.
    private var invalidSignature: TamgaSigningKeyError {
        get throws { .signatureVerificationFailed(available: [try ProofV3Vectors.load().kid]) }
    }

    @Test("the vector key's id is SHA-384 over its SPKI DER, and every case is covered")
    func keyIdMatchesAndCasesAreCovered() throws {
        let vectors = try ProofV3Vectors.load()
        #expect(TamgaSigningKey.mlDsa87(publicKey: vectors.publicKeyB64).kid == vectors.kid)
        #expect(Set(vectors.cases.map(\.name)) == [
            "valid", "too_old", "issued_in_future", "other_product", "suspended_licence",
            "signed_by_unknown_key", "payload_swapped_signature_kept"
        ])
    }

    @Test("valid: verifies, and exposes the signed licence, machine and dataset")
    func valid() throws {
        let vectors = try ProofV3Vectors.load()
        let verified = try outcome("valid", now: Self.issuedAt + 3600, product: true).get()
        #expect(verified.accountId == vectors.expected.accountId)
        #expect(verified.machineId == vectors.expected.machineId)
        #expect(verified.licenseId == vectors.expected.licenseId)
        #expect(verified.productId == vectors.expected.productId)
        #expect(verified.fingerprint == vectors.expected.fingerprint)
        #expect(verified.issuedAt == Self.issuedAt)
        #expect(verified.keyId == vectors.kid)
        #expect(verified.suspended == false)
        #expect(verified.licenseStatus == "ACTIVE")
        #expect(verified.dataset == .object(["nonce": .string("verifier-nonce-123")]))
        #expect(!verified.rawPayload.isEmpty)
    }

    @Test("too_old: older than maxAge throws proofTooOld, unlimited does not")
    func tooOld() throws {
        let failure = checkoutFailure(try outcome("too_old", now: Self.issuedAt))
        #expect(failure == .proofTooOld(issuedAt: 1_764_288_000))
        _ = try outcome("too_old", now: Self.issuedAt, maxAge: .unlimited).get()
    }

    @Test("issued_in_future: more than 60 s ahead throws proofNotYetValid")
    func issuedInFuture() throws {
        #expect(checkoutFailure(try outcome("issued_in_future", now: Self.issuedAt))
            == .proofNotYetValid(issuedAt: 1_764_461_400))
    }

    @Test("other_product: a pinned product throws productMismatch")
    func otherProduct() throws {
        let vectors = try ProofV3Vectors.load()
        #expect(checkoutFailure(try outcome("other_product", now: Self.issuedAt + 60, product: true))
            == .productMismatch(expected: vectors.expected.productId,
                                actual: "01936f3e-0000-7000-8000-00000000d999"))
    }

    @Test("suspended_licence throws licenseSuspended")
    func suspended() throws {
        guard case .licenseSuspended(let license, _)? =
                checkoutFailure(try outcome("suspended_licence", now: Self.issuedAt + 60)) else {
            Issue.record("expected licenseSuspended")
            return
        }
        #expect(license.suspended)
    }

    @Test("signed_by_unknown_key and a swapped payload both fail the signature")
    func signatureFailures() throws {
        for name in ["signed_by_unknown_key", "payload_swapped_signature_kept"] {
            #expect(signingKeyFailure(try outcome(name, now: Self.issuedAt + 60)) == (try invalidSignature),
                    "\(name)")
        }
    }

    @Test("the valid payload signed under another context, or none, fails the signature")
    func wrongContextProofsAreRejected() throws {
        let vectors = try ProofV3Vectors.load()
        let wrong = try MlDsaVectors.load().wrongContext.offlineProofs
        #expect(wrong.count == 2)
        for (name, proof) in wrong {
            #expect(signingKeyFailure(verify(proof, vectors: vectors, now: Self.issuedAt + 60))
                == (try invalidSignature), "\(name)")
        }
    }

    @Test("the signature is verified before the payload is decoded")
    func verifyBeforeDecode() throws {
        let vectors = try ProofV3Vectors.load()
        let fakeSignature = Base64URL.encode(Data(count: MlDsa87.signatureLength))
        let result = verify("v3.!!!notbase64!!!.\(fakeSignature)", vectors: vectors, now: Self.issuedAt)
        #expect(signingKeyFailure(result) == (try invalidSignature))
    }

    @Test("a signature that is not exactly 4627 bytes, or not base64url, is refused",
          arguments: [Data(count: 64), Data(count: MlDsa87.signatureLength - 1),
                      Data(count: MlDsa87.signatureLength + 1)])
    func wrongSignatureLengthIsRefused(signature: Data) throws {
        let vectors = try ProofV3Vectors.load()
        let valid = try #require(vectors.cases.first { $0.name == "valid" }).proof
        let middle = valid.split(separator: ".")[1]
        let result = verify("v3.\(middle).\(Base64URL.encode(signature))", vectors: vectors, now: Self.issuedAt)
        #expect(signingKeyFailure(result) == (try invalidSignature))
        let padded = verify(valid + "=", vectors: vectors, now: Self.issuedAt)
        #expect(signingKeyFailure(padded) == (try invalidSignature))
    }

    @Test("account, machine, fingerprint, licence and dataset must all match")
    func bindings() throws {
        let vectors = try ProofV3Vectors.load()
        let proof = try #require(vectors.cases.first { $0.name == "valid" }).proof
        let base = expectation(vectors)
        func run(_ mutate: (inout ProofV3Expectation) -> Void) -> TamgaCheckoutError? {
            var expected = base
            mutate(&expected)
            return checkoutError {
                _ = try MachineProof.verifyV3(
                    proof, signingKeys: [.mlDsa87(publicKey: vectors.publicKeyB64)],
                    expected: expected, maxAge: .unlimited, now: Self.issuedAt + 60)
            }
        }
        #expect(run { $0.accountId = "other" } == .proofMismatch("account"))
        #expect(run { $0.machineId = "other" } == .proofMismatch("machine"))
        #expect(run { $0.fingerprint = "other" } == .proofMismatch("fingerprint"))
        #expect(run { $0.licenseId = "other" } == .licenseMismatch(
            expected: "other", actual: vectors.expected.licenseId))
        #expect(run { $0.dataset = .object(["nonce": .string("replayed")]) } == .proofMismatch("dataset"))
    }

    @Test("v1x0 and v2 proofs are not v3 proofs", arguments: ["v1x0.AAAA", "v2.AAAA.AAAA", "v3.AAAA", "v3.a.b.c", ""])
    func otherFormatsAreRefused(proof: String) throws {
        let vectors = try ProofV3Vectors.load()
        let error = checkoutError {
            _ = try MachineProof.verifyV3(
                proof, signingKeys: [.mlDsa87(publicKey: vectors.publicKeyB64)],
                expected: expectation(vectors), maxAge: .unlimited, now: Self.issuedAt)
        }
        #expect(error?.caseName == "unsupportedAlgorithm")
    }

    @Test("an empty or unusable key set is its own error")
    func noUsableKey() throws {
        let vectors = try ProofV3Vectors.load()
        let proof = try #require(vectors.cases.first { $0.name == "valid" }).proof
        for keys in [[], [TamgaSigningKey(kid: "x", algorithm: "ed25519", publicKey: vectors.publicKeyB64)]] {
            guard case .failure(let error) = verify(proof, vectors: vectors, now: Self.issuedAt, keys: keys) else {
                Issue.record("must not verify")
                continue
            }
            #expect(error as? TamgaSigningKeyError == .noUsableSigningKey(available: keys.map(\.kid)))
        }
    }
}
