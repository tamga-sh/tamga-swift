import Crypto
import Foundation
import Testing

@testable import Tamga

/// The shared cross-SDK ML-DSA-87 vectors (`ml_dsa_vectors.json`), produced by
/// Python `cryptography`, an implementation independent of both the server's
/// aws-lc-rs and this SDK's CryptoKit/BoringSSL.
@Suite("ML-DSA-87 conformance (shared vectors)")
struct MlDsaConformanceTests {
    static let issuedAt: Int64 = 1_764_460_800
    /// The values the vector payloads carry (tamga-api `generate_ml_dsa_vectors.py`).
    static let licenceKey = "TAMGA-VECTOR-KEY-0001"
    static let licenceId = "01936f3e-0000-7000-8000-00000000b001"
    static let policyId = "01936f3e-0000-7000-8000-00000000c001"
    static let productId = "01936f3e-0000-7000-8000-00000000d001"
    static let fingerprint = String(repeating: "f", count: 64)

    private func publicKey(_ vectors: MlDsaVectors) throws -> Data {
        try #require(Data(base64Encoded: vectors.key.publicKeySpkiB64))
    }

    @Test("the vector set is version 3 and names the four older context strings this SDK uses")
    func contextStrings() throws {
        let vectors = try MlDsaVectors.load()
        #expect(vectors.version == 3)
        // The offline-bundle context is newer than this vector file: its own vectors are
        // `offline-bundle-v1.json`.
        #expect(Set(vectors.contexts.values)
            == Set(MlDsa87.Context.allCases.map(\.string)).subtracting(["tamga/offline-bundle/v1"]))
        #expect(MlDsa87.Context.offlineBundle.string == "tamga/offline-bundle/v1")
        #expect(MlDsa87.Context.licenseFile.string == "tamga/license-file/v1")
        #expect(MlDsa87.Context.machineFile.string == "tamga/machine-file/v1")
        #expect(MlDsa87.Context.offlineProof.string == "tamga/offline-proof/v3")
        #expect(MlDsa87.Context.validationResponse.string == "tamga/validation-response/v1")
        #expect(MlDsa87.Context.licenseFile.bytes == Data("tamga/license-file/v1".utf8))
    }

    @Test("the published key is a 2614-byte SPKI with the fixed 22-byte prefix")
    func publicKeyShape() throws {
        let vectors = try MlDsaVectors.load()
        let spki = try publicKey(vectors)
        #expect(spki.count == MlDsa87.spkiLength)
        #expect(Array(spki.prefix(22)) == MlDsa87.spkiPrefix)
        #expect(MlDsa87.rawPublicKey(fromSPKI: spki)?.count == MlDsa87.rawPublicKeyLength)
        #expect(MlDsa87.keyId(forSPKI: spki) == vectors.key.kid)
    }

    // MARK: - Licence files

    @Test("the plain licence file verifies and decodes")
    func plainLicenceFile() throws {
        let vectors = try MlDsaVectors.load()
        let file = try LicenseFile.parse(vectors.licenceFile.plain.certificate)
        #expect(try file.verify(publicKey: publicKey(vectors)))
        let verified = try file.verifyWithClaims(
            publicKey: publicKey(vectors), licenseKey: Self.licenceKey, now: Self.issuedAt)
        #expect(verified.license.id == Self.licenceId)
        #expect(verified.license.policyId == Self.policyId)
        #expect(verified.license.productId == Self.productId)
        #expect(verified.claims.kid == vectors.key.kid)
        #expect(verified.claims.jti == "vector-jti-0001")
    }

    @Test("the encrypted licence file verifies and decrypts with its licence key")
    func encryptedLicenceFile() throws {
        let vectors = try MlDsaVectors.load()
        let file = try LicenseFile.parse(vectors.licenceFile.encrypted.certificate)
        #expect(try file.verify(publicKey: publicKey(vectors)))
        let licenseKey = try #require(vectors.licenceFile.encrypted.licenseKey)
        let verified = try file.verifyWithClaims(
            publicKey: publicKey(vectors), licenseKey: licenseKey, now: Self.issuedAt)
        #expect(verified.license.id == Self.licenceId)
        #expect(verified.claims.kid == vectors.key.kid)
    }

    @Test("a licence file verifies through a key set built from the published key")
    func licenceFileThroughAKeySet() throws {
        let vectors = try MlDsaVectors.load()
        let file = try LicenseFile.parse(vectors.licenceFile.plain.certificate)
        let verified = try file.verifyWithClaims(
            signingKeys: [.mlDsa87(publicKey: vectors.otherPublicKeySpkiB64),
                          .mlDsa87(publicKey: vectors.key.publicKeySpkiB64)],
            licenseKey: Self.licenceKey, now: Self.issuedAt)
        #expect(verified.key.kid == vectors.key.kid)
    }

    @Test("the vector files do not verify under the other public key")
    func otherKeyIsRefused() throws {
        let vectors = try MlDsaVectors.load()
        let other = try #require(Data(base64Encoded: vectors.otherPublicKeySpkiB64))
        #expect(try !LicenseFile.parse(vectors.licenceFile.plain.certificate).verify(publicKey: other))
        #expect(try !MachineFile.parse(vectors.machineFile.certificate).verify(scheme: .mlDsa87Sign, publicKey: other))
    }

    // MARK: - Machine file

    @Test("the machine file verifies under the machine-file context")
    func machineFile() throws {
        let vectors = try MlDsaVectors.load()
        let file = try MachineFile.parse(vectors.machineFile.certificate)
        #expect(try file.verify(scheme: .mlDsa87Sign, publicKey: publicKey(vectors)))
        #expect(try file.verify(scheme: .none, publicKey: publicKey(vectors)))
    }

    /// Not only the signature: alg, decode, payload shape, the required
    /// licence and policy ids, the fingerprint binding and the claims.
    @Test("the machine file passes the full verify path")
    func machineFileFullVerify() throws {
        let vectors = try MlDsaVectors.load()
        let file = try MachineFile.parse(vectors.machineFile.certificate)
        let verified = try file.verifyWithClaims(
            scheme: .mlDsa87Sign, publicKey: publicKey(vectors), licenseKey: Self.licenceKey,
            fingerprint: Self.fingerprint,
            options: MachineVerifyOptions(
                requireExpiry: true, expectedLicenseId: Self.licenceId,
                expectedPolicyIds: [Self.policyId], now: Self.issuedAt))
        #expect(verified.machine.id == "01936f3e-0000-7000-8000-00000000e001")
        #expect(verified.machine.licenseId == Self.licenceId)
        #expect(verified.machine.policyId == Self.policyId)
        #expect(verified.machine.fingerprint == Self.fingerprint)
        #expect(verified.claims.kid == vectors.key.kid)
        #expect(verified.claims.jti == "vector-jti-0002")

        let otherMachine = checkoutError {
            _ = try file.verifyWithClaims(
                scheme: .mlDsa87Sign, publicKey: publicKey(vectors), licenseKey: Self.licenceKey,
                fingerprint: String(repeating: "0", count: 64), now: Self.issuedAt)
        }
        #expect(otherMachine?.caseName == "fingerprintMismatch")
    }

    @Test("the licence and machine vectors verify as a pair")
    func licenceAndMachinePair() throws {
        let vectors = try MlDsaVectors.load()
        let pair = try TamgaOffline.verifyLicenseAndMachine(
            licenseFile: vectors.licenceFile.plain.certificate,
            machineFile: vectors.machineFile.certificate,
            credentials: OfflineCredentials(licenseKey: Self.licenceKey, fingerprint: Self.fingerprint),
            signingKeys: [.mlDsa87(publicKey: vectors.key.publicKeySpkiB64)],
            options: LicenseVerifyOptions(now: Self.issuedAt))
        #expect(pair.license.license.id == Self.licenceId)
        #expect(pair.machine.machine.licenseId == Self.licenceId)
        #expect(pair.machine.key.kid == vectors.key.kid)
    }

    // MARK: - wrong_context: right key, right bytes, wrong context

    /// A machine-file certificate (label `MACHINE FILE`) whose signature was
    /// made under the licence-file context. The machine-file verifier uses
    /// the machine-file context, so it must refuse it; and because the label
    /// is not `LICENSE FILE`, the licence-file verifier refuses it at parse.
    @Test("machine_file_signed_as_licence_file is refused by both verifiers")
    func machineFileSignedAsLicenceFile() throws {
        let vectors = try MlDsaVectors.load()
        let pem = vectors.wrongContext.machineFileSignedAsLicenceFile
        #expect(try !MachineFile.parse(pem).verify(scheme: .mlDsa87Sign, publicKey: publicKey(vectors)))
        #expect(throws: TamgaCheckoutError.offlineFileFormat(
            "Missing '-----BEGIN LICENSE FILE-----' marker.")) { _ = try LicenseFile.parse(pem) }
    }

    @Test("licence_file_signed_as_machine_file is refused by both verifiers")
    func licenceFileSignedAsMachineFile() throws {
        let vectors = try MlDsaVectors.load()
        let pem = vectors.wrongContext.licenceFileSignedAsMachineFile
        #expect(try !LicenseFile.parse(pem).verify(publicKey: publicKey(vectors)))
        #expect(throws: TamgaCheckoutError.offlineFileFormat(
            "Missing '-----BEGIN MACHINE FILE-----' marker.")) { _ = try MachineFile.parse(pem) }
    }

    @Test("machine_file_signed_with_empty_context is refused")
    func machineFileSignedWithEmptyContext() throws {
        let vectors = try MlDsaVectors.load()
        let file = try MachineFile.parse(vectors.wrongContext.machineFileSignedWithEmptyContext)
        #expect(try !file.verify(scheme: .mlDsa87Sign, publicKey: publicKey(vectors)))
        let error = checkoutError {
            _ = try file.verifyWithClaims(
                scheme: .mlDsa87Sign, publicKey: publicKey(vectors), licenseKey: "",
                fingerprint: Self.fingerprint, now: Self.issuedAt)
        }
        #expect(error?.caseName == "signatureVerificationFailed")
    }

    // MARK: - Cross-kind: the caller's expected kind picks the context

    /// The `BEGIN` label is outside the signed bytes. A verifier that took the
    /// context from it would accept a genuine machine file in a "verify licence
    /// file" call once the label was edited. Here the label says `LICENSE FILE`
    /// but the bytes are a genuine machine file, so the licence-file verifier
    /// must use the licence-file context and fail.
    @Test("a genuine machine file relabelled as a licence file fails the licence-file verifier")
    func genuineMachineFileIsNotALicenceFile() throws {
        let vectors = try MlDsaVectors.load()
        let genuine = vectors.machineFile.certificate
        #expect(throws: TamgaCheckoutError.offlineFileFormat(
            "Missing '-----BEGIN LICENSE FILE-----' marker.")) { _ = try LicenseFile.parse(genuine) }

        let relabelled = genuine
            .replacingOccurrences(of: "-----BEGIN MACHINE FILE-----", with: "-----BEGIN LICENSE FILE-----")
            .replacingOccurrences(of: "-----END MACHINE FILE-----", with: "-----END LICENSE FILE-----")
        let file = try LicenseFile.parse(relabelled)
        #expect(try !file.verify(publicKey: publicKey(vectors)))
        let error = checkoutError {
            _ = try file.verifyWithClaims(publicKey: publicKey(vectors), licenseKey: "", now: Self.issuedAt)
        }
        #expect(error?.caseName == "signatureVerificationFailed")
    }

    @Test("a genuine licence file relabelled as a machine file fails the machine-file verifier")
    func genuineLicenceFileIsNotAMachineFile() throws {
        let vectors = try MlDsaVectors.load()
        let genuine = vectors.licenceFile.plain.certificate
        #expect(throws: TamgaCheckoutError.offlineFileFormat(
            "Missing '-----BEGIN MACHINE FILE-----' marker.")) { _ = try MachineFile.parse(genuine) }

        let relabelled = genuine
            .replacingOccurrences(of: "-----BEGIN LICENSE FILE-----", with: "-----BEGIN MACHINE FILE-----")
            .replacingOccurrences(of: "-----END LICENSE FILE-----", with: "-----END MACHINE FILE-----")
        let file = try MachineFile.parse(relabelled)
        #expect(try !file.verify(scheme: .mlDsa87Sign, publicKey: publicKey(vectors)))
    }

    @Test("the offline-verifier pair refuses swapped licence and machine files")
    func offlineVerifierRefusesSwappedFiles() throws {
        let vectors = try MlDsaVectors.load()
        let licence = vectors.licenceFile.plain.certificate
        let machine = vectors.machineFile.certificate
        #expect(throws: TamgaCheckoutError.offlineFileFormat("Missing '-----BEGIN LICENSE FILE-----' marker.")) {
            _ = try TamgaOffline.verifyLicenseAndMachine(
                licenseFile: machine, machineFile: licence,
                credentials: OfflineCredentials(licenseKey: "", fingerprint: Self.fingerprint),
                signingKeys: [.mlDsa87(publicKey: vectors.key.publicKeySpkiB64)])
        }
    }

    // MARK: - The primitive

    /// The context is passed to ML-DSA as FIPS 204 frames it
    /// (`0x00 ‖ len ‖ ctx ‖ M`, done by the library), not concatenated onto the
    /// message: a signature over `ctx ‖ M` with an empty context must not verify.
    @Test("the context is a FIPS 204 context, not a message prefix")
    func contextIsNotAMessagePrefix() throws {
        let key = TestMlDsaKey()
        let message = Data("enc-bytes".utf8)
        let context = MlDsa87.Context.licenseFile
        #expect(MlDsa87.verify(publicKeySPKI: key.spki, message: message,
                               signature: key.sign(message, context: context), context: context))
        let prefixed = key.sign(context.bytes + message, rawContext: nil)
        #expect(!MlDsa87.verify(publicKeySPKI: key.spki, message: message, signature: prefixed, context: context))
        #expect(!MlDsa87.verify(publicKeySPKI: key.spki, message: context.bytes + message,
                                signature: prefixed, context: context))
    }

    @Test("every pair of distinct contexts is mutually exclusive")
    func contextsDoNotCrossVerify() {
        let key = TestMlDsaKey()
        let message = Data("payload".utf8)
        for signedUnder in MlDsa87.Context.allCases {
            let signature = key.sign(message, context: signedUnder)
            for verifiedUnder in MlDsa87.Context.allCases {
                #expect(MlDsa87.verify(publicKeySPKI: key.spki, message: message, signature: signature,
                                       context: verifiedUnder) == (signedUnder == verifiedUnder))
            }
        }
    }

    @Test("a malformed key or a signature of the wrong length is refused, not trapped on")
    func malformedInputsAreRefused() {
        let key = TestMlDsaKey()
        let message = Data("m".utf8)
        let signature = key.sign(message, context: .machineFile)
        #expect(!MlDsa87.verify(publicKeySPKI: key.spki, message: message,
                                signature: signature.dropLast(), context: .machineFile))
        #expect(!MlDsa87.verify(publicKeySPKI: key.spki, message: message,
                                signature: signature + Data([0]), context: .machineFile))
        #expect(!MlDsa87.verify(publicKeySPKI: key.privateKey.publicKey.rawRepresentation, message: message,
                                signature: signature, context: .machineFile))
        #expect(!MlDsa87.verify(publicKeySPKI: Data(), message: message, signature: signature, context: .machineFile))
        #expect(MlDsa87.rawPublicKey(fromSPKI: Data(count: MlDsa87.spkiLength)) == nil)
    }

    @Test("a signature made with the vector's own private seed verifies under its public key")
    func vectorSeedReproducesThePublicKey() throws {
        let vectors = try MlDsaVectors.load()
        let pkcs8 = try #require(Data(base64Encoded: vectors.key.privateKeyPkcs8B64))
        #expect(pkcs8.count == 54)
        let privateKey = try MLDSA87.PrivateKey(seedRepresentation: pkcs8.suffix(32), publicKey: nil)
        #expect(Data(MlDsa87.spkiPrefix) + privateKey.publicKey.rawRepresentation == (try publicKey(vectors)))
    }
}
