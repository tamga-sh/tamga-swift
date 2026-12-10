import Foundation

/// The inner `{enc, sig, alg}` JSON structure carried inside a `.lic` file's
/// PEM envelope.
struct LicenseFileCertificate: Decodable {
    /// Base64-encoded license payload -- either AES-256-GCM ciphertext
    /// (encrypted license) or plain JSON (unencrypted), depending on `alg`.
    let enc: String
    /// Base64-encoded ML-DSA-87 signature (4627 bytes), computed over the
    /// ASCII/UTF-8 bytes of `enc`'s base64 string itself, not the decoded
    /// payload bytes.
    let sig: String
    /// Algorithm identifier -- exactly `"base64+ml-dsa-87"` (plain) or
    /// `"aes-256-gcm+ml-dsa-87"` (encrypted). See `OfflineFileAlgorithm`.
    let alg: String
}

/// Parses, verifies, and decrypts an offline `.lic` license file:
/// ```
/// -----BEGIN LICENSE FILE-----
/// <base64 of JSON: { "enc": "<base64>", "sig": "<base64 ML-DSA-87 sig>", "alg": "..." }>
/// -----END LICENSE FILE-----
/// ```
///
/// `alg` is exactly `"base64+ml-dsa-87"` (plain) or `"aes-256-gcm+ml-dsa-87"`
/// (encrypted). The signature is ML-DSA-87 (FIPS 204, pure) under the
/// account's key with the context string `tamga/license-file/v1`.
///
/// SECURITY -- the context comes from the caller, never from the file. Calling
/// this type says "I expect a licence file", so verification always uses the
/// licence-file context. The `BEGIN` label is outside the signed bytes and is
/// attacker-controlled, so it is never mapped to a context: `parse` requires it
/// to be exactly `LICENSE FILE` and rejects anything else, and a machine file
/// whose label was rewritten still fails the signature check under this
/// context.
///
/// CRITICAL -- the single most consequential correctness trap in this SDK:
/// the signature covers `enc`'s ASCII/UTF-8 bytes of the BASE64
/// STRING ITSELF, NOT the base64-decoded bytes. Get the byte source wrong
/// and every `.lic` file either fails verification (safe but broken) or,
/// worse, a bug that skips verification silently accepts forged files. See
/// the `CRITICAL:` comment at the call site in `verify(publicKey:)`.
///
/// GOTCHA: `includes` is always `[]` server-side -- this SDK does not model
/// an "embedded relationships via checkout" feature. GOTCHA: checkout `id`
/// is a fresh UUIDv7 per call, not idempotent. GOTCHA: the `ttl`/`expiry`
/// fields on the JSON:API checkout response *envelope* are metadata only --
/// whoever holds the file can drop the envelope, and the server does not
/// re-check them on later validation. The expiry that matters is the signed
/// `exp` claim inside the file (`LicenseFileClaims`), which
/// `verifyWithClaims(publicKey:licenseKey:now:)` enforces; enforcing it
/// is entirely this SDK's client-side responsibility.
public struct LicenseFile: Sendable {
    private static let beginMarker = "-----BEGIN LICENSE FILE-----"
    private static let endMarker = "-----END LICENSE FILE-----"

    /// The parsed, unverified `{enc, sig, alg}` certificate.
    let certificate: LicenseFileCertificate

    private init(certificate: LicenseFileCertificate) {
        self.certificate = certificate
    }

    /// Parses a PEM-wrapped `.lic` file. Does NOT verify the signature --
    /// call `verify(publicKey:)` or `verifyAndDecrypt(publicKey:licenseKey:)`
    /// separately.
    public static func parse(_ pem: String) throws -> LicenseFile {
        let inner = try PemEnvelope.strip(pem, beginMarker: beginMarker, endMarker: endMarker)
        guard let jsonBytes = Data(base64Encoded: inner) else {
            throw TamgaCheckoutError.offlineFileFormat("License file body is not valid base64.")
        }

        let certificate: LicenseFileCertificate
        do {
            try StrictJSON.validate(jsonBytes)
            certificate = try TamgaJSONCoding.decoder.decode(LicenseFileCertificate.self, from: jsonBytes)
        } catch {
            throw TamgaCheckoutError.offlineFileFormat("License file certificate JSON is malformed: \(error)")
        }

        return LicenseFile(certificate: certificate)
    }

    /// Verifies the ML-DSA-87 signature against the account's public key: the
    /// 2614-byte `SubjectPublicKeyInfo` DER (`mlDsa87PublicKey`, or a key-set
    /// `publicKey`, base64-decoded). Returns `true`/`false` rather than
    /// throwing on a verification failure specifically -- callers that need a
    /// fail-closed exception should use `verifyAndDecrypt(publicKey:licenseKey:)`.
    ///
    /// - Throws: `TamgaCheckoutError.unsupportedAlgorithm` if `alg` is not one
    ///   of the two ML-DSA-87 strings.
    public func verify(publicKey: Data) throws -> Bool {
        try validateAlgorithm()

        guard let signature = Data(base64Encoded: certificate.sig) else {
            return false
        }

        // CRITICAL: sign/verify over `enc`'s base64 STRING bytes (UTF-8 of
        // the string itself), NOT the base64-decoded payload bytes. This is
        // the single most consequential correctness trap in this SDK -- see
        // type-level remarks above.
        let message = Data(certificate.enc.utf8)
        return MlDsa87.verify(
            publicKeySPKI: publicKey, message: message, signature: signature, context: .licenseFile)
    }

    /// Rejects an `alg` this type cannot verify, before any key is looked at.
    ///
    /// Exact match against the two documented literal values; see
    /// `OfflineFileAlgorithm`.
    ///
    /// Split out of `verify(publicKey:)` so the key-set path can raise a bad
    /// `alg` once, up front, instead of once per candidate key.
    @discardableResult
    func validateAlgorithm() throws -> OfflineFileAlgorithm {
        try OfflineFileAlgorithm.parse(certificate.alg, kind: "license")
    }

    /// Full verify pipeline: verifies the ML-DSA-87 signature (fails closed),
    /// then decrypts (if `alg` indicates AES-256-GCM) or plain-decodes the
    /// `enc` payload, parses the embedded `{"data": <LicenseResource>}` JSON
    /// into a `License`, and enforces the signed `exp` claim against the
    /// system clock. Use `verifyWithClaims(publicKey:licenseKey:now:)` to
    /// supply a trusted timestamp instead, or to read the claims back.
    ///
    /// - Parameter licenseKey: used to derive the AES-256-GCM key (via
    ///   `Hkdf.deriveLicenseFileKey`) for an encrypted file. Ignored for a
    ///   plain (unencrypted) file, but still required by this method's
    ///   signature for a uniform call shape across both cases.
    /// - Throws: `TamgaCheckoutError.signatureVerificationFailed`,
    ///   `.expired(_:)`, `.decryptionFailed(_:)`, `.unsupportedAlgorithm(_:)`
    ///   or `.offlineFileFormat(_:)` -- never a successfully-returned
    ///   unverified `License`.
    public func verifyAndDecrypt(
        publicKey: Data,
        licenseKey: String,
        options: LicenseVerifyOptions = LicenseVerifyOptions()
    ) throws -> License {
        try verifyWithClaims(publicKey: publicKey, licenseKey: licenseKey, options: options).license
    }

    /// How much clock skew is tolerated when checking `exp`.
    ///
    /// Deliberately small. The client's clock is under the attacker's control,
    /// so a generous allowance is just a free extension on every expired file;
    /// this covers ordinary NTP drift and nothing more.
    static let clockSkewToleranceSeconds: Int64 = 60

    /// As `verifyAndDecrypt(publicKey:licenseKey:)`, also returning the signed
    /// claims and taking the current time from the caller.
    ///
    /// Two uses for `now`. Tests get determinism. And an application that keeps
    /// a server-supplied timestamp -- the recommended defence against a user
    /// winding the system clock back to revive an expired file -- can pass that
    /// instead of trusting the local clock.
    ///
    /// Expiry is enforced either way; it is not opt-in.
    public func verifyWithClaims(
        publicKey: Data,
        licenseKey: String,
        now: Int64
    ) throws -> (license: License, claims: LicenseFileClaims) {
        let verified = try verifiedPayload(
            publicKey: publicKey, licenseKey: licenseKey, now: now, options: LicenseVerifyOptions())
        return (verified.license, verified.claims)
    }

    /// As above, with the caller's requirements and the raw verified payload.
    /// The clock is `options.now`, or the system clock when that is `nil`.
    public func verifyWithClaims(
        publicKey: Data,
        licenseKey: String,
        options: LicenseVerifyOptions
    ) throws -> VerifiedLicense {
        try verifiedPayload(
            publicKey: publicKey, licenseKey: licenseKey, now: options.resolvedNow, options: options)
    }

    /// The whole pipeline, in the order the contract fixes:
    /// signature, encryption requirement, decrypt/decode, payload shape, key
    /// compare, `exp`/`iat`, product/policy, licence state, entitlements.
    /// Nothing decoded from the payload is observable before the signature has
    /// passed, and steps one to five never put payload content in an error.
    func verifiedPayload(
        publicKey: Data,
        licenseKey: String,
        now: Int64,
        options: LicenseVerifyOptions
    ) throws -> VerifiedLicense {
        let algorithm = try validateAlgorithm()
        guard try verify(publicKey: publicKey) else {
            throw TamgaCheckoutError.signatureVerificationFailed
        }

        let isEncrypted = algorithm.isEncrypted
        if options.requireEncrypted && !isEncrypted {
            throw TamgaCheckoutError.encryptionRequired
        }

        guard let payloadBytes = Data(base64Encoded: certificate.enc) else {
            throw TamgaCheckoutError.offlineFileFormat("License file 'enc' is not valid base64.")
        }

        let jsonBytes: Data
        switch algorithm {
        case .encrypted:
            jsonBytes = try Self.decryptPayload(payloadBytes, licenseKey: licenseKey)
        case .plain:
            jsonBytes = payloadBytes
        }

        let payload: JSONAPIPayload<LicenseAttributes>
        do {
            try StrictJSON.validate(jsonBytes)
            payload = try TamgaJSONCoding.decoder.decode(JSONAPIPayload<LicenseAttributes>.self, from: jsonBytes)
        } catch {
            throw TamgaCheckoutError.offlineFileFormat("License file payload JSON is malformed: \(error)")
        }

        // Second line behind the alg gate: a file must not reach the expiry
        // check with nothing to check.
        guard let claims = payload.meta else {
            throw TamgaCheckoutError.offlineFileFormat(
                "License file payload is missing the signed 'meta' claims."
            )
        }

        // The server always signs `product_id` and `policy_id`. A file without
        // them cannot be bound to anything, so it is refused rather than
        // returned with the binding silently absent.
        guard let attributes = payload.data.attributes,
              attributes.productId != nil, attributes.policyId != nil else {
            throw TamgaCheckoutError.offlineFileFormat(
                "License file payload is missing the signed 'product_id' or 'policy_id'.")
        }

        // A plain file carries the key in the clear, so nothing about the
        // decrypt step tied it to the key the caller holds. An empty key is a
        // mismatch: it must not switch the comparison off.
        if !isEncrypted, let signedKey = attributes.key,
           licenseKey.isEmpty || !ConstantTime.equals(signedKey, licenseKey) {
            throw TamgaCheckoutError.licenseKeyMismatch
        }

        let license = License.fromResource(payload.data)
        // Step 6, before any time or state check: an expired or suspended file of
        // ANOTHER product must say so, and must never reach a grace-period
        // handler that keeps reading its signed limits.
        try OfflineChecks.checkBinding(license, options: options)
        try OfflineChecks.checkTimes(claims: claims, now: now,
                                     requireExpiry: options.requireExpiry)
        try OfflineChecks.checkState(license, claims: claims, now: now, options: options)
        return VerifiedLicense(license: license, claims: claims, rawPayload: jsonBytes)
    }

    static func decryptPayload(_ payloadBytes: Data, licenseKey: String) throws -> Data {
        let key = Hkdf.deriveLicenseFileKey(licenseKey: licenseKey)
        // Concatenated, NOT dot-separated: `encode_license_file` base64s a
        // single `nonce ‖ ciphertext ‖ tag` buffer, where the machine-file
        // encoder delegates to `FieldEncryption::encrypt` and gets two
        // separately-base64'd halves. Verified against both server encoders --
        // the two file types really do differ here.
        return try EncryptedPayloadDecryptor.decryptConcatenated(
            payloadBytes, key: key, context: "Encrypted license file"
        )
    }
}
