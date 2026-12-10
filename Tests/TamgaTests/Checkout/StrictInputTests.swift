import Foundation
import Testing

@testable import Tamga

/// Inputs a verifier must refuse with this SDK's own error -- never a trap,
/// never a reading another parser would not share: JSON that is not strictly
/// one document, numbers that do not fit, and clocks or ages out of range.
@Suite("Strict inputs: JSON, clocks and ages")
struct StrictInputTests {
    static let builder = SignedFileBuilder()
    static let now = SignedFileBuilder.issuedAt

    /// A licence file whose signature is valid over `payload`, so every
    /// refusal below happens after the signature has passed.
    static func licence(payload: String) -> String {
        let enc = CheckoutFixture.plainEnc(json: Data(payload.utf8))
        return CheckoutFixture.wrapLicensePEM(
            enc: enc, sig: CheckoutFixture.licenseSign(enc: enc, privateKey: builder.privateKey),
            alg: "base64+ml-dsa-87")
    }

    static func machine(payload: String) -> String {
        let enc = CheckoutFixture.plainEnc(json: Data(payload.utf8))
        return CheckoutFixture.wrapMachinePEM(
            enc: enc, sig: CheckoutFixture.machineSign(enc: enc, privateKey: builder.privateKey),
            alg: "base64+ml-dsa-87")
    }

    static var validLicencePayload: String {
        String(bytes: builder.licenseJSON(.init()), encoding: .utf8) ?? ""
    }

    /// `payload` with `insertion` placed just before the closing brace of
    /// `meta`, which is the last member of the builder's payload.
    static func withMetaMember(_ payload: String, _ insertion: String) -> String {
        String(payload.dropLast(2)) + insertion + "}}"
    }

    // MARK: - Files

    @Test("a signed licence payload that is not strict JSON is offlineFileFormat, naming the reason",
          arguments: [
              (#","iat":1"#, "duplicate member 'iat'"),
              (",\"\\u0069at\":1", "duplicate member 'iat'"),
              (#","x":NaN"#, "unexpected value"),
              (#","x":Infinity"#, "unexpected value"),
              (#","x":1e400"#, "number out of range"),
              (#","x":-1e400"#, "number out of range"),
              (#","x":01"#, "malformed object")
          ])
    func licencePayloadMustBeStrict(insertion: String, reason: String) throws {
        let payload = Self.withMetaMember(Self.validLicencePayload, insertion)
        let file = try LicenseFile.parse(Self.licence(payload: payload))
        #expect(try file.verify(publicKey: Self.builder.privateKey.spki))
        let error = checkoutError {
            _ = try file.verifyWithClaims(
                publicKey: Self.builder.privateKey.spki, licenseKey: SignedFileBuilder.licenseKey, now: Self.now)
        }
        #expect(error == .offlineFileFormat("License file payload JSON is malformed: \(reason)"))
    }

    /// Fits a double but not `Int64`: the decoder's own error, mapped, not a trap.
    @Test("an iat that does not fit Int64 is offlineFileFormat")
    func oversizedIntegerIsAFormatError() throws {
        let payload = Self.validLicencePayload.replacingOccurrences(
            of: "\"iat\":\(Self.now)", with: "\"iat\":99999999999999999999")
        let file = try LicenseFile.parse(Self.licence(payload: payload))
        let error = checkoutError {
            _ = try file.verifyWithClaims(
                publicKey: Self.builder.privateKey.spki, licenseKey: SignedFileBuilder.licenseKey, now: Self.now)
        }
        #expect(error?.caseName == "offlineFileFormat")
        #expect(error.map { "\($0.localizedDescription)" }?.hasPrefix("License file payload JSON is malformed") == true)
    }

    @Test("a duplicated member in a machine payload is offlineFileFormat")
    func machinePayloadMustBeStrict() throws {
        let valid = try #require(String(bytes: Self.builder.machineJSON(.init()), encoding: .utf8))
        let file = try MachineFile.parse(Self.machine(payload: Self.withMetaMember(valid, #","kid":"x""#)))
        let error = checkoutError {
            _ = try file.verifyWithClaims(
                scheme: .mlDsa87Sign, publicKey: Self.builder.privateKey.spki,
                licenseKey: SignedFileBuilder.licenseKey, fingerprint: SignedFileBuilder.fingerprint, now: Self.now)
        }
        #expect(error == .offlineFileFormat("Machine file payload JSON is malformed: duplicate member 'kid'"))
    }

    @Test("a duplicated member in the certificate JSON is refused at parse", arguments: [
        ("-----BEGIN LICENSE FILE-----", "-----END LICENSE FILE-----", "License"),
        ("-----BEGIN MACHINE FILE-----", "-----END MACHINE FILE-----", "Machine")
    ])
    func certificateMustBeStrict(begin: String, end: String, kind: String) {
        let json = #"{"enc":"e30=","sig":"AA==","alg":"base64+ml-dsa-87","alg":"aes-256-gcm+ml-dsa-87"}"#
        let pem = "\(begin)\n\(Data(json.utf8).base64EncodedString())\n\(end)"
        let error = checkoutError {
            if kind == "License" { _ = try LicenseFile.parse(pem) } else { _ = try MachineFile.parse(pem) }
        }
        #expect(error == .offlineFileFormat("\(kind) file certificate JSON is malformed: duplicate member 'alg'"))
    }

    // MARK: - Clocks

    @Test("a clock before the epoch or past 9999 is invalidArgument on every file entry point",
          arguments: [Int64.min, -1, OfflineChecks.latestClock + 1, Int64.max])
    func clockOutOfRangeIsRefused(now: Int64) throws {
        let expected = TamgaCheckoutError.invalidArgument(
            "The verification clock \(now) is not between 0 and \(OfflineChecks.latestClock) unix seconds.")
        let licence = try LicenseFile.parse(Self.builder.licenseFile())
        #expect(checkoutError {
            _ = try licence.verifyWithClaims(
                publicKey: Self.builder.privateKey.spki, licenseKey: SignedFileBuilder.licenseKey, now: now)
        } == expected)
        #expect(checkoutError {
            _ = try licence.verifyWithClaims(
                signingKeys: [Self.builder.signingKey], licenseKey: SignedFileBuilder.licenseKey, now: now)
        } == expected)

        let machine = try MachineFile.parse(Self.builder.machineFile())
        #expect(checkoutError {
            _ = try machine.verifyWithClaims(
                scheme: .mlDsa87Sign, publicKey: Self.builder.privateKey.spki,
                licenseKey: SignedFileBuilder.licenseKey, fingerprint: SignedFileBuilder.fingerprint, now: now)
        } == expected)
    }

    @Test("the last accepted clock still verifies a file with no exp")
    func latestClockIsAccepted() throws {
        let licence = try LicenseFile.parse(Self.builder.licenseFile())
        let verified = try licence.verifyWithClaims(
            publicKey: Self.builder.privateKey.spki, licenseKey: SignedFileBuilder.licenseKey,
            now: OfflineChecks.latestClock)
        #expect(verified.claims.exp == nil)
    }

    // MARK: - Proofs

    /// A v3 proof over `payload`, signed by the builder's key.
    static func proof(payload: String) -> String {
        let segment = Base64URL.encode(Data(payload.utf8))
        let signature = builder.privateKey.sign(Data(segment.utf8), context: .offlineProof)
        return "v3.\(segment).\(Base64URL.encode(signature))"
    }

    static let proofPayload = """
    {"v":3,"iat":\(now),"kid":"k","account":{"id":"a"},\
    "license":{"id":"l","policy_id":"p","product_id":"pr","status":"ACTIVE","expiry":null,"suspended":false},\
    "machine":{"id":"m","fingerprint":"f"},"dataset":{}}
    """

    static let expectation = ProofV3Expectation(accountId: "a", machineId: "m", fingerprint: "f")

    static func verifyProof(_ proof: String, maxAge: ProofMaxAge, now: Int64) throws -> VerifiedProofV3 {
        try MachineProof.verifyV3(
            proof, signingKeys: [builder.signingKey], expected: expectation, maxAge: maxAge, now: now)
    }

    @Test("the hand-built proof verifies, so the refusals below are about one input each")
    func handBuiltProofVerifies() throws {
        let verified = try Self.verifyProof(Self.proof(payload: Self.proofPayload), maxAge: .unlimited, now: Self.now)
        #expect(verified.machineId == "m")
    }

    /// A proof outlives a key rotation, so a retired key in the set still
    /// verifies it (a live validation reply is the one place it does not).
    @Test("a proof signed by a retired key verifies under a set holding that key as retired")
    func retiredKeyVerifiesAProof() throws {
        let current = TestMlDsaKey()
        let retired = Self.builder.privateKey.signingKey(status: TamgaSigningKey.retiredStatus)
        #expect(retired.isRetired)
        let proof = Self.proof(payload: Self.proofPayload)
        let verified = try MachineProof.verifyV3(
            proof, signingKeys: [current.signingKey, retired],
            expected: Self.expectation, maxAge: .unlimited, now: Self.now)
        #expect(verified.machineId == "m")

        // Without the retired key the same proof fails, so it was the one that verified.
        let error = try #require(throws: TamgaSigningKeyError.self) {
            try MachineProof.verifyV3(
                proof, signingKeys: [current.signingKey],
                expected: Self.expectation, maxAge: .unlimited, now: Self.now)
        }
        #expect(error == .signatureVerificationFailed(available: [current.signingKey.kid]))
    }

    @Test("a negative maxAge is invalidArgument; only .unlimited switches the age check off")
    func negativeMaxAgeIsRefused() throws {
        let proof = Self.proof(payload: Self.proofPayload)
        let error = checkoutError { _ = try Self.verifyProof(proof, maxAge: .seconds(-1), now: Self.now) }
        #expect(error == .invalidArgument("The offline proof maxAge -1 is negative."))

        let later = Self.now + 1_000_000
        #expect(checkoutError { _ = try Self.verifyProof(proof, maxAge: .seconds(0), now: later) }
            == .proofTooOld(issuedAt: Self.now))
        #expect(try Self.verifyProof(proof, maxAge: .unlimited, now: later).issuedAt == Self.now)
    }

    @Test("a proof clock out of range is invalidArgument, never an overflow trap",
          arguments: [Int64.min, -1, Int64.max])
    func proofClockOutOfRange(now: Int64) {
        let error = checkoutError {
            _ = try Self.verifyProof(Self.proof(payload: Self.proofPayload), maxAge: .seconds(Int64.max), now: now)
        }
        #expect(error == .invalidArgument(
            "The verification clock \(now) is not between 0 and \(OfflineChecks.latestClock) unix seconds."))
    }

    /// The age comparison must not overflow for an extreme signed `iat`.
    @Test("an extreme iat with the largest maxAge is judged, not trapped", arguments: [Int64.min, Int64.max])
    func extremeIatDoesNotTrap(iat: Int64) {
        let payload = Self.proofPayload.replacingOccurrences(of: "\"iat\":\(Self.now)", with: "\"iat\":\(iat)")
        let error = checkoutError {
            _ = try Self.verifyProof(Self.proof(payload: payload), maxAge: .seconds(Int64.max), now: Self.now)
        }
        #expect(error == (iat < 0 ? .proofTooOld(issuedAt: iat) : .proofNotYetValid(issuedAt: iat)))
    }

    @Test("a signed proof payload that is not strict JSON is offlineFileFormat", arguments: [
        (#"{"v":3,"v":3}"#, "duplicate member 'v'"),
        (#"{"v":NaN}"#, "unexpected value"),
        (#"{"v":1e999}"#, "number out of range")
    ])
    func proofPayloadMustBeStrict(payload: String, reason: String) {
        let error = checkoutError {
            _ = try Self.verifyProof(Self.proof(payload: payload), maxAge: .unlimited, now: Self.now)
        }
        #expect(error == .offlineFileFormat("Offline proof payload JSON is malformed: \(reason)"))
    }
}
