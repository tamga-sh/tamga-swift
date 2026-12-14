import Crypto
import Foundation
import Tamga

extension TestSigningKey {
    /// Builds the `.tamga` bundle the server would mint for `spec`, signed by this key: an
    /// envelope `{enc, sig, alg}` signed over `enc` with the context `tamga/offline-bundle/v1`,
    /// around two encrypted files that pass `TamgaOffline.verifyLicenseAndMachine`. For
    /// **tests only**; the signature is randomised, like the real one.
    public func offlineBundle(_ spec: TestOfflineBundleSpec) throws -> String {
        try signOfflineBundle(payload: offlineBundlePayload(spec), alg: spec.alg)
    }

    /// Wraps `payload` as it is in a `.tamga` envelope signed by this key. The payload is not
    /// validated, so a test can build a malformed one.
    public func signOfflineBundle(payload: Data, alg: String? = nil) throws -> String {
        let enc = payload.base64EncodedString()
        let signature = try sign(Data(enc.utf8), context: .offlineBundle)
        return try Self.wrapOfflineBundle(
            enc: enc, signature: signature.base64EncodedString(), alg: alg ?? "base64+ml-dsa-87")
    }

    /// Writes an envelope with the given fields in the `.tamga` PEM armour at 64 columns. It
    /// signs nothing: use it for a wrong signature, a signature over other bytes or a wrong
    /// `alg`.
    public static func wrapOfflineBundle(enc: String, signature: String, alg: String) throws -> String {
        let envelope = try TestJSON.encode(TestBundleEnvelope(enc: enc, sig: signature, alg: alg))
        let body = envelope.base64EncodedString()
        var lines = ["-----BEGIN TAMGA OFFLINE BUNDLE-----"]
        var rest = Substring(body)
        while !rest.isEmpty {
            lines.append(String(rest.prefix(64)))
            rest = rest.dropFirst(64)
        }
        lines.append("-----END TAMGA OFFLINE BUNDLE-----")
        return lines.joined(separator: "\n") + "\n"
    }

    /// The signed JSON of the bundle, with both inner files built and signed by this key.
    func offlineBundlePayload(_ spec: TestOfflineBundleSpec) throws -> Data {
        let resolved = try TestResolvedBundle(spec: spec, signerKid: kid)
        let licenseFile: String
        let machineFile: String
        if spec.plainFiles {
            licenseFile = try self.licenseFile(resolved.license)
            machineFile = try self.machineFile(resolved.machine)
        } else {
            licenseFile = try self.licenseFile(resolved.license, encrypted: true)
            machineFile = try self.machineFile(resolved.machine, encryptedWithLicenseKey: spec.licenseKey)
        }
        let attributes: [String: JSONValue] = [
            "kind": .string(resolved.kind), "account_id": .string(resolved.accountId),
            "product_id": .string(resolved.productId), "license_id": .string(resolved.licenseId),
            "machine_id": .string(resolved.machineId), "fingerprint": .string(resolved.fingerprint),
            "request_nonce": .string(resolved.nonce), "request_digest": .string(resolved.digest),
            "license_file": .string(licenseFile), "machine_file": .string(machineFile)
        ]
        return try TestJSON.encode(
            TestFileDocument(
                data: TestFileResource(id: resolved.claims.jti, type: "offline-bundles", attributes: attributes),
                meta: TestFileMeta(
                    iat: resolved.claims.issuedAt, exp: resolved.machine.claims.expiresAt,
                    jti: resolved.claims.jti, kid: resolved.claims.kid ?? kid)))
    }
}

private struct TestBundleEnvelope: Encodable {
    let enc: String
    let sig: String
    let alg: String
}

/// A spec with every default and request-derived value applied.
struct TestResolvedBundle {
    var kind: String
    var accountId: String
    var productId: String
    var licenseId: String
    var machineId: String
    var fingerprint: String
    var nonce: String
    var digest: String
    var claims: TestFileClaims
    var license: TestLicensePayload
    var machine: TestMachinePayload

    init(spec: TestOfflineBundleSpec, signerKid: String) throws {
        let request = try spec.request.map(TestRequestFields.parse)
        let defaults = (license: TestLicensePayload(), machine: TestMachinePayload())
        kind = spec.kind ?? request?.kind ?? "activate"
        accountId = spec.accountId ?? request?.accountId ?? TestOfflineBundleSpec.defaultAccountId
        productId = spec.productId ?? request?.productId ?? defaults.license.productId ?? ""
        licenseId = spec.licenseId ?? request?.licenseId ?? defaults.license.id
        machineId = spec.machineId ?? request?.machineId ?? defaults.machine.id
        fingerprint = spec.fingerprint ?? request?.fingerprint ?? defaults.machine.fingerprint
        guard let nonce = spec.requestNonce ?? request?.nonce, let digest = spec.requestDigest ?? request?.digest else {
            throw TestSignerError.invalidArgument(
                "an offline bundle needs a request, or both requestNonce and requestDigest")
        }
        self.nonce = nonce
        self.digest = digest
        claims = spec.claims
        let fileClaims = TestFileClaims(
            issuedAt: spec.claims.issuedAt, expiresAt: spec.claims.expiresAt, jti: UUID().uuidString.lowercased(),
            kid: nil)
        license = TestLicensePayload(
            id: licenseId, key: spec.licenseKey, productId: productId, claims: fileClaims)
        machine = TestMachinePayload(
            id: machineId, licenseId: licenseId, fingerprint: fingerprint,
            claims: TestFileClaims(
                issuedAt: fileClaims.issuedAt, expiresAt: fileClaims.expiresAt,
                jti: UUID().uuidString.lowercased(), kid: nil))
        spec.customizeLicense?(&license)
        spec.customizeMachine?(&machine)
    }
}

/// What a bundle builder needs from a `tor1` request.
struct TestRequestFields {
    let kind: String?
    let accountId: String?
    let productId: String?
    let licenseId: String?
    let machineId: String?
    let fingerprint: String?
    let nonce: String?
    let digest: String

    static func parse(_ text: String) throws -> TestRequestFields {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("tor1."), let raw = Base64URL.decode(String(trimmed.dropFirst(5))),
              let object = try? JSONSerialization.jsonObject(with: raw) as? [String: Any]
        else {
            throw TestSignerError.invalidArgument("the offline request is not a tor1 request")
        }
        return TestRequestFields(
            kind: object["kind"] as? String, accountId: object["account_id"] as? String,
            productId: object["product_id"] as? String, licenseId: object["license_id"] as? String,
            machineId: object["machine_id"] as? String, fingerprint: object["fingerprint"] as? String,
            nonce: object["nonce"] as? String,
            digest: SHA256.hash(data: Data(trimmed.utf8)).map { String(format: "%02x", $0) }.joined())
    }
}
