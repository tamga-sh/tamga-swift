import Foundation

/// The inner `{enc, sig, alg}` JSON structure carried inside a `.machine`
/// file's PEM envelope -- same shape as `LicenseFileCertificate`.
struct MachineFileCertificate: Decodable {
    /// The payload. For a plain file, base64 of the payload JSON. For an
    /// encrypted file, `"<nonce_b64>.<cipher_b64>"` -- two SEPARATELY
    /// base64-encoded halves, so the whole string is not itself valid base64.
    /// Which one it is comes from `alg`'s encoding prefix, never from whether
    /// a `.` happens to be present.
    let enc: String
    /// The signature over `enc`'s string bytes, base64-encoded. Covers `enc`
    /// and nothing else -- `alg` and `sig` are outside it.
    let sig: String
    /// The algorithm identifier, matched exactly by `OfflineFileAlgorithm`.
    /// Read only to branch on encryption, never to select a verifier: there is
    /// only one.
    let alg: String
}

/// Parses, verifies, and decrypts an offline `.machine` file:
/// ```
/// -----BEGIN MACHINE FILE-----
/// <base64 of JSON: { "enc": "<base64>", "sig": "<base64 sig>", "alg": "..." }>
/// -----END MACHINE FILE-----
/// ```
/// Same inner `{enc, sig, alg}` JSON shape as `LicenseFile`.
///
/// Signed with ML-DSA-87 (FIPS 204, pure) under the account's key, exactly like
/// a licence file, with the context string `tamga/machine-file/v1`: `alg` is
/// `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87`, and nothing else is accepted.
///
/// SECURITY -- the context comes from the caller, never from the file. Calling
/// this type says "I expect a machine file", so verification always uses the
/// machine-file context. The `BEGIN` label is outside the signed bytes and is
/// attacker-controlled: `parse` requires it to be exactly `MACHINE FILE` and
/// rejects anything else, and it is never mapped to a context.
///
/// The `scheme` parameter on the verify methods is the licence's own `scheme`
/// and is there to refuse a record that declares anything other than
/// ML-DSA-87: `.none` (unset) and `.mlDsa87Sign` verify, an unrecognised scheme
/// throws `TamgaCheckoutError.schemeNotSupported`. It never selects an
/// algorithm.
///
/// Encryption key derivation is HKDF-SHA256 (`Hkdf.deriveMachineFileKey`):
/// `salt = "tamga:machine-file-key-v1"`, `ikm = <license key>`,
/// `info = <fingerprint>`. License files use the same primitive with a
/// different salt and info (`Hkdf.deriveLicenseFileKey`) -- same KDF, never
/// the same key. Decryption here requires BOTH the license key AND the target
/// machine's fingerprint, which is what binds a machine file to one machine.
///
/// Like a license file, a machine file carries signed `meta` claims: the server
/// signs `{"data": <machine>, "meta": {iat, exp, jti, kid}}`. A verifier that
/// ignores them lets an expired machine file verify forever.
///
/// `exp` is optional by design: the server sets it from `ttl`, and
/// a checkout made without a `ttl` produces a file with no `exp` that
/// genuinely never expires. Absence is legitimate and is not an error.
/// Presence is enforced, against the same 60-second skew tolerance the license
/// file path uses (`LicenseFile.clockSkewToleranceSeconds` -- one constant, so
/// the two file types cannot drift into different grace periods).
///
/// GOTCHA: `ttl` is server-validated `> 0 && <= 31536000` (365
/// days) -- the SDK's checkout call validates this client-side too, to fail
/// fast, in addition to handling the server's `422 TTL_INVALID`.
///
/// Pass the public key exactly as the server's account resource publishes it:
/// the 2614-byte `SubjectPublicKeyInfo` DER of the account's ML-DSA-87 key
/// (`mlDsa87PublicKey`), decoded from base64.
public struct MachineFile: Sendable {
    private static let beginMarker = "-----BEGIN MACHINE FILE-----"
    private static let endMarker = "-----END MACHINE FILE-----"

    /// The maximum `ttl` the server accepts for machine checkout: 365 days
    /// in seconds.
    public static let maxTtlSeconds = 31_536_000

    /// The parsed, unverified `{enc, sig, alg}` certificate.
    let certificate: MachineFileCertificate

    private init(certificate: MachineFileCertificate) {
        self.certificate = certificate
    }

    /// Parses a PEM-wrapped `.machine` file. Does NOT verify the signature.
    public static func parse(_ pem: String) throws -> MachineFile {
        let inner = try PemEnvelope.strip(pem, beginMarker: beginMarker, endMarker: endMarker)
        guard let jsonBytes = Data(base64Encoded: inner) else {
            throw TamgaCheckoutError.offlineFileFormat("Machine file body is not valid base64.")
        }

        let certificate: MachineFileCertificate
        do {
            try StrictJSON.validate(jsonBytes)
            certificate = try TamgaJSONCoding.decoder.decode(MachineFileCertificate.self, from: jsonBytes)
        } catch {
            throw TamgaCheckoutError.offlineFileFormat("Machine file certificate JSON is malformed: \(error)")
        }

        return MachineFile(certificate: certificate)
    }

    /// Client-side validation mirroring the server's `422 TTL_INVALID` check
    /// -- fails fast before a checkout request is even sent.
    public static func validateTtl(_ ttl: Int) throws {
        guard ttl > 0, ttl <= maxTtlSeconds else {
            throw TamgaCheckoutError.ttlInvalid("ttl must be > 0 and <= \(maxTtlSeconds) (365 days); got \(ttl).")
        }
    }

    /// Checks the licence's scheme and the file's self-declared `alg`, and
    /// returns the latter parsed.
    ///
    /// The scheme is refused first, before the string is looked at: an
    /// unrecognised scheme is not an ML-DSA-87 licence and has no verifiable
    /// form.
    func validatedAlgorithm(scheme: LicenseScheme) throws -> OfflineFileAlgorithm {
        guard scheme.isSupported else {
            throw TamgaCheckoutError.schemeNotSupported(
                "The license declares signing scheme '\(scheme.rawValue)', which this SDK does not "
                    + "support. Only ML_DSA_87_SIGN (or an unset scheme) is verifiable.")
        }
        return try OfflineFileAlgorithm.parse(certificate.alg, kind: "machine")
    }

    /// Verifies the signature against the account's public key (SPKI DER).
    ///
    /// - Throws: `TamgaCheckoutError.schemeNotSupported` if `scheme` is not
    ///   `.none` or `.mlDsa87Sign`; `.unsupportedAlgorithm` if `alg` is not
    ///   one of the two ML-DSA-87 strings.
    public func verify(scheme: LicenseScheme, publicKey: Data) throws -> Bool {
        _ = try validatedAlgorithm(scheme: scheme)
        return verifySignature(publicKey: publicKey)
    }

    /// The signature check on its own, with `alg` already validated by the
    /// caller. Split out so `verifyWithClaims` can hold the parsed algorithm
    /// it needs for the payload branch without parsing twice.
    func verifySignature(publicKey: Data) -> Bool {
        guard let signature = Data(base64Encoded: certificate.sig) else {
            return false
        }
        // CRITICAL: the signature covers `enc`'s STRING bytes, not its decoded
        // bytes -- the same trap `LicenseFile` documents at length. It also
        // covers only `enc`: `alg` and `sig` are outside it, which is why
        // `validatedAlgorithm` exists.
        let message = Data(certificate.enc.utf8)
        return MlDsa87.verify(
            publicKeySPKI: publicKey, message: message, signature: signature, context: .machineFile)
    }

    /// Full verify pipeline: verifies the signature (fails closed), then
    /// decrypts or plain-decodes the `enc` payload, parses the embedded
    /// `{"data": <MachineResource>, "meta": <claims>}` JSON, and enforces the
    /// signed `exp` claim against the system clock.
    ///
    /// Use `verifyWithClaims(scheme:publicKey:licenseKey:fingerprint:now:)` to
    /// supply a trusted timestamp instead of the local clock, or to read the
    /// claims back.
    ///
    /// - Parameter scheme: the license's `scheme`; see type-level remarks.
    /// - Parameter licenseKey: HKDF input keying material for an encrypted
    ///   file. Ignored for a plain file, but still required for a uniform call
    ///   shape across both.
    /// - Parameter fingerprint: the target machine's fingerprint -- HKDF
    ///   `info` for an encrypted file. Decryption fails closed (AES-GCM auth
    ///   failure) if this doesn't match the machine the file was issued for.
    ///
    ///   NOTE that this binds an ENCRYPTED file only. A plain machine file is
    ///   signed but not encrypted, so there is no key derivation to fail and
    ///   this argument goes unused on that path -- a plain file issued for
    ///   another machine will verify here. Its binding lives in the signed
    ///   payload's own `fingerprint` field, which is returned on the `Machine`
    ///   and which a caller accepting plain files must compare itself. The
    ///   SDK deliberately does not enforce the match: `tamga-go`'s
    ///   `MachineFile.Verify` behaves the same way, and making one SDK stricter
    ///   than the fleet would reject files the others accept.
    /// - Throws: `TamgaCheckoutError.signatureVerificationFailed`,
    ///   `.expired(_:)`, `.decryptionFailed(_:)`, `.unsupportedAlgorithm(_:)`,
    ///   `.schemeNotSupported(_:)` or `.offlineFileFormat(_:)` -- never a
    ///   successfully-returned unverified or expired `Machine`.
    public func verifyAndDecrypt(
        scheme: LicenseScheme, publicKey: Data, licenseKey: String, fingerprint: String,
        options: MachineVerifyOptions = MachineVerifyOptions()
    ) throws -> Machine {
        try verifyWithClaims(
            scheme: scheme, publicKey: publicKey, licenseKey: licenseKey,
            fingerprint: fingerprint, options: options
        ).machine
    }

    /// As `verifyAndDecrypt(scheme:publicKey:licenseKey:fingerprint:)`, also
    /// returning the signed claims and taking the current time from the caller.
    ///
    /// Two uses for `now`, both the same as the license-file path's. Tests get
    /// determinism. And an application that keeps a server-supplied timestamp
    /// -- the recommended defence against a user winding the system clock back
    /// to revive an expired file -- can pass that instead of trusting the local
    /// clock, which on an offline-verification path is by definition under the
    /// attacker's control.
    ///
    /// Expiry is enforced either way; it is not opt-in. `iat`, `jti` and `kid`
    /// come back unenforced, for a caller that wants replay detection (`jti`)
    /// or to reason about key rotation (`kid`).
    public func verifyWithClaims(
        scheme: LicenseScheme,
        publicKey: Data,
        licenseKey: String,
        fingerprint: String,
        now: Int64
    ) throws -> (machine: Machine, claims: LicenseFileClaims) {
        let verified = try verifiedPayload(
            scheme: scheme, publicKey: publicKey,
            credentials: OfflineCredentials(licenseKey: licenseKey, fingerprint: fingerprint),
            options: MachineVerifyOptions(now: now))
        return (verified.machine, verified.claims)
    }

    /// As above, with the caller's requirements and the raw verified payload.
    /// The clock is `options.now`, or the system clock when that is `nil`.
    public func verifyWithClaims(
        scheme: LicenseScheme,
        publicKey: Data,
        licenseKey: String,
        fingerprint: String,
        options: MachineVerifyOptions
    ) throws -> VerifiedMachine {
        try verifiedPayload(
            scheme: scheme, publicKey: publicKey,
            credentials: OfflineCredentials(licenseKey: licenseKey, fingerprint: fingerprint),
            options: options)
    }

    func verifiedPayload(
        scheme: LicenseScheme,
        publicKey: Data,
        credentials: OfflineCredentials,
        options: MachineVerifyOptions
    ) throws -> VerifiedMachine {
        let licenseKey = credentials.licenseKey
        let fingerprint = credentials.fingerprint
        // Order is the security property here: validate `alg`, verify the
        // signature over the raw `enc` string, and only then interpret any
        // structure inside `enc`. Splitting, base64-decoding or decrypting
        // attacker-supplied bytes before the signature has passed hands an
        // attacker a parser to aim at.
        let algorithm = try validatedAlgorithm(scheme: scheme)

        guard verifySignature(publicKey: publicKey) else {
            throw TamgaCheckoutError.signatureVerificationFailed
        }

        if options.requireEncrypted && !algorithm.isEncrypted {
            throw TamgaCheckoutError.encryptionRequired
        }

        let jsonBytes: Data
        switch algorithm {
        case .encrypted:
            // NOT a single base64 blob with a 12-byte nonce sliced off the
            // front -- that is what this SDK did, and it could not open a
            // single encrypted machine file the server ever issued. See
            // `EncryptedPayloadDecryptor.decryptDotSeparated`.
            let key = Hkdf.deriveMachineFileKey(licenseKey: licenseKey, fingerprint: fingerprint)
            jsonBytes = try EncryptedPayloadDecryptor.decryptDotSeparated(
                certificate.enc, key: key, context: "Encrypted machine file"
            )
        case .plain:
            // Branch on the encoding from `alg`, never on whether a `.`
            // happens to appear: base64's own alphabet excludes `.`, but
            // deciding by content would let the payload pick its own decoder.
            guard let payloadBytes = Data(base64Encoded: certificate.enc) else {
                throw TamgaCheckoutError.offlineFileFormat("Machine file 'enc' is not valid base64.")
            }
            jsonBytes = payloadBytes
        }

        let payload: JSONAPIPayload<MachineAttributes>
        do {
            try StrictJSON.validate(jsonBytes)
            payload = try TamgaJSONCoding.decoder.decode(JSONAPIPayload<MachineAttributes>.self, from: jsonBytes)
        } catch {
            throw TamgaCheckoutError.offlineFileFormat("Machine file payload JSON is malformed: \(error)")
        }

        // Second line behind the `alg` gate: a file that got past it must not
        // then reach the expiry check with nothing to check.
        guard let claims = payload.meta else {
            throw TamgaCheckoutError.offlineFileFormat(
                "Machine file payload is missing the signed 'meta' claims."
            )
        }

        try checkBinding(
            payload.data, claims: claims, isPlain: !algorithm.isEncrypted,
            credentials: credentials, options: options)
        return VerifiedMachine(
            machine: Machine.fromResource(payload.data), claims: claims, rawPayload: jsonBytes)
    }
}
