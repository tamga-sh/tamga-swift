import Foundation
import Testing

@testable import Tamga

@Suite("Offline proof v2 (shared vectors)")
struct ProofV2Tests {
    static let issuedAt: Int64 = 1_764_460_800

    private func vectors() throws -> ProofV2Vectors {
        try VectorFixture.decode(ProofV2Vectors.self, "offline-proof-v2")
    }

    private func expectation(_ vectors: ProofV2Vectors, product: Bool = false) -> ProofV2Expectation {
        let expected = vectors.expected
        return ProofV2Expectation(
            accountId: expected.accountId, machineId: expected.machineId,
            fingerprint: expected.fingerprint, licenseId: expected.licenseId,
            productId: product ? expected.productId : nil,
            dataset: .object(["nonce": .string(expected.datasetNonce)]))
    }

    private func outcome(
        _ name: String, now: Int64, maxAge: ProofMaxAge = .seconds(86_400),
        product: Bool = false, keys: [TamgaSigningKey]? = nil
    ) throws -> Result<VerifiedProofV2, TamgaCheckoutError> {
        let vectors = try vectors()
        let proof = try #require(vectors.cases.first { $0.name == name }).proof
        let signingKeys = keys ?? [.ed25519(publicKey: vectors.publicKeyB64)]
        do {
            return .success(try MachineProof.verifyV2(
                proof, signingKeys: signingKeys,
                expected: expectation(vectors, product: product), maxAge: maxAge,
                now: now))
        } catch let error as TamgaCheckoutError {
            return .failure(error)
        }
    }

    @Test("the vector key's id is the one the files name")
    func keyIdMatches() throws {
        let vectors = try vectors()
        #expect(TamgaSigningKey.ed25519(publicKey: vectors.publicKeyB64).kid == vectors.kid)
    }

    @Test("valid: verifies, and exposes the signed licence, machine and dataset")
    func valid() throws {
        let verified = try outcome("valid", now: Self.issuedAt + 3600, product: true).get()
        let vectors = try vectors()
        #expect(verified.accountId == vectors.expected.accountId)
        #expect(verified.licenseId == vectors.expected.licenseId)
        #expect(verified.productId == vectors.expected.productId)
        #expect(verified.fingerprint == vectors.expected.fingerprint)
        #expect(verified.issuedAt == Self.issuedAt)
        #expect(verified.keyId == vectors.kid)
        #expect(verified.suspended == false)
        #expect(verified.dataset == .object(["nonce": .string(vectors.expected.datasetNonce)]))
        #expect(!verified.rawPayload.isEmpty)
    }

    @Test("too_old: older than maxAge throws proofTooOld, unlimited does not")
    func tooOld() throws {
        let now = Self.issuedAt
        let oldIssuedAt: Int64 = 1_764_288_000
        guard case .failure(let error) = try outcome("too_old", now: now) else {
            Issue.record("expected a failure")
            return
        }
        #expect(error == .proofTooOld(issuedAt: oldIssuedAt))
        _ = try outcome("too_old", now: now, maxAge: .unlimited).get()
    }

    @Test("issued_in_future: more than 60 s ahead throws proofNotYetValid")
    func issuedInFuture() throws {
        guard case .failure(let error) = try outcome("issued_in_future", now: Self.issuedAt) else {
            Issue.record("expected a failure")
            return
        }
        #expect(error == .proofNotYetValid(issuedAt: 1_764_461_400))
    }

    @Test("other_product: a pinned product throws productMismatch")
    func otherProduct() throws {
        let vectors = try vectors()
        guard case .failure(let error) = try outcome(
            "other_product", now: Self.issuedAt + 60, product: true) else {
            Issue.record("expected a failure")
            return
        }
        #expect(error == .productMismatch(
            expected: vectors.expected.productId, actual: "01936f3e-0000-7000-8000-00000000d999"))
    }

    @Test("suspended_licence throws licenseSuspended")
    func suspended() throws {
        guard case .failure(let error) = try outcome("suspended_licence", now: Self.issuedAt + 60),
              case .licenseSuspended(let license, _) = error else {
            Issue.record("expected licenseSuspended")
            return
        }
        #expect(license.suspended)
    }

    @Test("signed_by_unknown_key and a swapped payload both fail the signature")
    func signatureFailures() throws {
        for name in ["signed_by_unknown_key", "payload_swapped_signature_kept"] {
            guard case .failure(let error) = try outcome(name, now: Self.issuedAt + 60) else {
                Issue.record("\(name) must not verify")
                continue
            }
            #expect(error == .signatureVerificationFailed, "\(name)")
        }
    }

    @Test("the signature is verified before the payload is decoded")
    func verifyBeforeDecode() throws {
        let garbage = "v2.!!!notbase64!!!.AAAA"
        let vectors = try vectors()
        let error = checkoutError {
            _ = try MachineProof.verifyV2(
                garbage, signingKeys: [.ed25519(publicKey: vectors.publicKeyB64)],
                expected: expectation(vectors), maxAge: .unlimited, now: Self.issuedAt)
        }
        #expect(error?.caseName == "signatureVerificationFailed" || error?.caseName == "offlineFileFormat")
    }

    @Test("account, machine, fingerprint, licence and dataset must all match")
    func bindings() throws {
        let vectors = try vectors()
        let proof = try #require(vectors.cases.first { $0.name == "valid" }).proof
        let base = expectation(vectors)
        func run(_ mutate: (inout ProofV2Expectation) -> Void) -> TamgaCheckoutError? {
            var expected = base
            mutate(&expected)
            return checkoutError {
                _ = try MachineProof.verifyV2(
                    proof, signingKeys: [.ed25519(publicKey: vectors.publicKeyB64)],
                    expected: expected, maxAge: .unlimited, now: Self.issuedAt + 60)
            }
        }
        #expect(run { $0.accountId = "other" } == .proofBindingMismatch("account"))
        #expect(run { $0.machineId = "other" } == .proofBindingMismatch("machine"))
        #expect(run { $0.fingerprint = "other" } == .fingerprintMismatch)
        #expect(run { $0.licenseId = "other" } == .licenseMismatch(
            expected: "other", actual: vectors.expected.licenseId))
        #expect(run { $0.dataset = .object(["nonce": .string("replayed")]) }
            == .proofBindingMismatch("dataset"))
    }

    @Test("the v1x0 prefix is not a v2 proof")
    func v1IsNotV2() throws {
        let vectors = try vectors()
        let error = checkoutError {
            _ = try MachineProof.verifyV2(
                "v1x0.AAAA", signingKeys: [.ed25519(publicKey: vectors.publicKeyB64)],
                expected: expectation(vectors), maxAge: .unlimited, now: Self.issuedAt)
        }
        #expect(error?.caseName == "unsupportedAlgorithm")
    }
}
