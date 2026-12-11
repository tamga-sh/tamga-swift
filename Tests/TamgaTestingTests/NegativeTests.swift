import Foundation
import Tamga
import TamgaTesting
import Testing

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

@Suite("TamgaTesting: what the verifiers must refuse")
struct NegativeTests {
    let key: TestSigningKey
    let other: TestSigningKey
    let claims = TestFileClaims()

    init() throws {
        key = try TestSigningKey()
        other = try TestSigningKey()
    }

    private func verifyLicense(_ pem: String, keys: [TamgaSigningKey]) throws {
        _ = try LicenseFile.parse(pem).verifyWithClaims(
            signingKeys: keys, licenseKey: Fixtures.licenseKey, now: Fixtures.now(claims))
    }

    private func verifyMachine(_ pem: String, keys: [TamgaSigningKey]) throws {
        _ = try MachineFile.parse(pem).verifyWithClaims(
            signingKeys: keys, scheme: .mlDsa87Sign, licenseKey: Fixtures.licenseKey,
            fingerprint: Fixtures.fingerprint, now: Fixtures.now(claims))
    }

    private func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// What a key-set verification throws when no key verifies the signature.
    private var refused: TamgaSigningKeyError {
        .signatureVerificationFailed(available: [key.kid])
    }

    /// Flips one base64 character of `enc`, leaving the encoding valid.
    private func tampered(_ enc: String) -> String {
        var characters = Array(enc)
        let index = characters.count / 2
        characters[index] = characters[index] == "A" ? "B" : "A"
        return String(characters)
    }

    // MARK: Another key

    @Test("files, proofs and replies signed by another key do not verify")
    func otherKey() async throws {
        let mine = [key.signingKey]
        #expect(throws: TamgaSigningKeyError.self) {
            try verifyLicense(other.licenseFile(TestLicensePayload(claims: claims)), keys: mine)
        }
        #expect(throws: TamgaSigningKeyError.self) {
            try verifyMachine(other.machineFile(TestMachinePayload(claims: claims)), keys: mine)
        }
        let payload = TestProofPayload()
        #expect(throws: TamgaSigningKeyError.self) {
            try MachineProof.verifyV3(
                other.offlineProof(payload), signingKeys: mine,
                expected: ProofV3Expectation(
                    accountId: payload.accountId, machineId: payload.machineId, fingerprint: payload.fingerprint),
                maxAge: .unlimited, now: payload.issuedAt)
        }
    }

    // MARK: Wrong context

    @Test("a licence file signed under the machine-file context fails, and the reverse")
    func wrongContextFiles() throws {
        var license = try Certificate(pem: key.licenseFile(TestLicensePayload(claims: claims)))
        license.sig = try key.sign(Data(license.enc.utf8), context: .machineFile).base64EncodedString()
        #expect(throws: refused) {
            try verifyLicense(license.pem(label: "LICENSE FILE"), keys: [key.signingKey])
        }

        var machine = try Certificate(pem: key.machineFile(TestMachinePayload(claims: claims)))
        machine.sig = try key.sign(Data(machine.enc.utf8), context: .licenseFile).base64EncodedString()
        #expect(throws: refused) {
            try verifyMachine(machine.pem(label: "MACHINE FILE"), keys: [key.signingKey])
        }
    }

    @Test("an empty or foreign context fails for a licence file")
    func rawContextFiles() throws {
        for context in [nil, Data("tamga/license-file/v2".utf8), Data()] as [Data?] {
            var license = try Certificate(pem: key.licenseFile(TestLicensePayload(claims: claims)))
            license.sig = try key.sign(Data(license.enc.utf8), rawContext: context).base64EncodedString()
            #expect(throws: refused) {
                try verifyLicense(license.pem(label: "LICENSE FILE"), keys: [key.signingKey])
            }
        }
    }

    @Test("a proof signed under another context fails")
    func wrongContextProof() throws {
        let payload = TestProofPayload()
        let middle = base64URL(try payload.json(signedBy: key))
        let signature = base64URL(try key.sign(Data(middle.utf8), context: .licenseFile))
        #expect(throws: TamgaSigningKeyError.self) {
            try MachineProof.verifyV3(
                "v3.\(middle).\(signature)", signingKeys: [key.signingKey],
                expected: ProofV3Expectation(
                    accountId: payload.accountId, machineId: payload.machineId, fingerprint: payload.fingerprint),
                maxAge: .unlimited, now: payload.issuedAt)
        }
    }

    // MARK: Tampering

    @Test("one altered byte of a plain or encrypted file's payload fails the signature")
    func tamperedFiles() throws {
        let material = Fixtures.licenseKey
        let licenses = [
            try key.licenseFile(TestLicensePayload(claims: claims)),
            try key.licenseFile(TestLicensePayload(claims: claims), encrypted: true)
        ]
        for pem in licenses {
            var certificate = try Certificate(pem: pem)
            certificate.enc = tampered(certificate.enc)
            #expect(throws: refused) {
                try verifyLicense(certificate.pem(label: "LICENSE FILE"), keys: [key.signingKey])
            }
        }
        let machines = [
            try key.machineFile(TestMachinePayload(claims: claims)),
            try key.machineFile(TestMachinePayload(claims: claims), encryptedWithLicenseKey: material)
        ]
        for pem in machines {
            var certificate = try Certificate(pem: pem)
            certificate.enc = tampered(certificate.enc)
            #expect(throws: refused) {
                try verifyMachine(certificate.pem(label: "MACHINE FILE"), keys: [key.signingKey])
            }
        }
    }

    @Test("a tampered proof payload fails the signature")
    func tamperedProof() throws {
        let payload = TestProofPayload()
        let parts = try key.offlineProof(payload).split(separator: ".").map(String.init)
        let forged = "v3.\(tampered(parts[1])).\(parts[2])"
        #expect(throws: TamgaSigningKeyError.self) {
            try MachineProof.verifyV3(
                forged, signingKeys: [key.signingKey],
                expected: ProofV3Expectation(
                    accountId: payload.accountId, machineId: payload.machineId, fingerprint: payload.fingerprint),
                maxAge: .unlimited, now: payload.issuedAt)
        }
    }

    @Test("a tampered signed reply fails the digest, and an unsigned reply is refused when signatures are required")
    func tamperedReply() async throws {
        let signer = key
        func send(_ reply: @escaping @Sendable (URLRequest) throws -> String) async -> TamgaError? {
            let client = TamgaClient(
                accountId: "01936f3e-0000-7000-8000-00000000a001", auth: .licenseKey(Fixtures.licenseKey),
                host: "https://api.example.test", maxRetries: 0, performer: RespondingPerformer(reply: reply),
                responseSigning: ResponseSigning(keySet: [signer.signingKey], require: true))
            do {
                _ = try await client.validateByKey(Fixtures.licenseKey)
                return nil
            } catch {
                return error as? TamgaError
            }
        }

        let tampered = await send { request in
            // The body is the first member; altering one character breaks the digest.
            try signer.signedValidationResponse(body: try TestValidationPayload().json(), for: request)
                .replacingOccurrences(of: "\"body\":\"e", with: "\"body\":\"f")
        }
        guard case .responseSignatureInvalid(let reason)? = tampered else {
            Issue.record("expected responseSignatureInvalid, got \(String(describing: tampered))")
            return
        }
        #expect(reason.hasSuffix("(content_digest)"))

        let unsigned = await send { _ in
            try #require(String(data: TestValidationPayload().json(), encoding: .utf8))
        }
        guard case .responseSignatureMissing? = unsigned else {
            Issue.record("expected responseSignatureMissing, got \(String(describing: unsigned))")
            return
        }
    }

    // MARK: Key sets and rotation

    @Test("files and proofs signed before a rotation still verify under the retired key")
    func retiredKeyStillVerifiesFiles() throws {
        let rotated = TestSigningKey.keySet(current: other, retired: [key])

        let license = try LicenseFile.parse(key.licenseFile(TestLicensePayload(claims: claims)))
            .verifyWithClaims(signingKeys: rotated, licenseKey: Fixtures.licenseKey, now: Fixtures.now(claims))
        #expect(license.key.kid == key.kid)
        #expect(license.key.isRetired)

        let machine = try MachineFile.parse(key.machineFile(TestMachinePayload(claims: claims)))
            .verifyWithClaims(
                signingKeys: rotated, scheme: .mlDsa87Sign, licenseKey: Fixtures.licenseKey,
                fingerprint: Fixtures.fingerprint, now: Fixtures.now(claims))
        #expect(machine.key.isRetired)

        let payload = TestProofPayload()
        let proof = try MachineProof.verifyV3(
            key.offlineProof(payload), signingKeys: rotated,
            expected: ProofV3Expectation(
                accountId: payload.accountId, machineId: payload.machineId, fingerprint: payload.fingerprint),
            maxAge: .unlimited, now: payload.issuedAt)
        #expect(proof.keyId == key.kid)

        // A file signed by the current key verifies too, and names it.
        let current = try LicenseFile.parse(other.licenseFile(TestLicensePayload(claims: claims)))
            .verifyWithClaims(signingKeys: rotated, licenseKey: Fixtures.licenseKey, now: Fixtures.now(claims))
        #expect(!current.key.isRetired)
    }

    @Test("a key set without the signing key refuses the file")
    func missingKey() throws {
        #expect(throws: TamgaSigningKeyError.self) {
            try verifyLicense(
                key.licenseFile(TestLicensePayload(claims: claims)), keys: TestSigningKey.keySet(current: other))
        }
    }

    @Test("a raw payload that is not JSON is signed, then refused as a malformed file")
    func malformedPayload() throws {
        let pem = try key.licenseFile(rawPayload: Data("not json".utf8))
        #expect(throws: TamgaCheckoutError.self) { try verifyLicense(pem, keys: [key.signingKey]) }
    }
}
