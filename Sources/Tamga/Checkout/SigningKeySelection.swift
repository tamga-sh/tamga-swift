import Foundation

/// Picks the signing key an offline file was actually signed with, out of the
/// set of keys the account has held.
///
/// Every usable key is tried against the signature and the first that passes
/// wins. Nothing inside `enc` is read on the way: the file's `kid` claim lives
/// inside the signed (and possibly encrypted) payload, so using it to pick a
/// key, or to label a failure, would mean parsing attacker-supplied bytes
/// before anything has vouched for them. When no key passes, the error lists
/// the ids that were tried and nothing else.
///
/// The cost is at most one ML-DSA-87 verification per key the account has
/// ever held, a fraction of a millisecond each, over a handful of keys.
enum SigningKeySelection {
    /// The key that verified, together with its decoded public key bytes.
    struct Match {
        let key: TamgaSigningKey
        let publicKey: Data
    }

    /// - Parameters:
    ///   - keys: the account's key set, in any order.
    ///   - verify: runs the file's signature check against one candidate's
    ///     decoded public key. Must not throw: `alg` validation belongs before
    ///     this call, not once per key.
    static func resolve(keys: [TamgaSigningKey], verify: (Data) -> Bool) throws -> Match {
        // An entry for another algorithm, or one whose key is not an ML-DSA-87
        // SPKI, cannot verify anything and is dropped rather than tried.
        let candidates = keys.compactMap { key -> Match? in
            guard key.isUsableMlDsa87, let bytes = key.publicKeyBytes else { return nil }
            return Match(key: key, publicKey: bytes)
        }
        guard !candidates.isEmpty else {
            throw TamgaSigningKeyError.noUsableSigningKey(available: keys.map(\.kid))
        }
        for candidate in candidates where verify(candidate.publicKey) {
            return candidate
        }
        throw TamgaSigningKeyError.signatureVerificationFailed(available: candidates.map(\.key.kid))
    }
}

/// A licence file that verified, and the key it verified under.
///
/// A struct rather than a tuple, and not only because SwiftLint dislikes
/// three-element tuples: a tuple's shape *is* its type, so gaining a field
/// later would break every call site, while a struct can gain one silently.
/// On a package whose consumers resolve `from:` and upgrade into minors
/// automatically, that difference decides whether the next addition here is
/// shippable without a major.
public struct VerifiedLicenseFile: Sendable {
    /// The decoded licence.
    public let license: License
    /// The claims carried inside the signed bytes.
    public let claims: LicenseFileClaims
    /// The key the signature verified under.
    ///
    /// Worth inspecting: `key.isRetired` means the file is authentic and was
    /// issued before the account's last rotation. Nothing is wrong with it,
    /// but whatever hands these out is due a fresh checkout.
    public let key: TamgaSigningKey
    /// The decrypted (or base64-decoded) JSON the signature covers, byte for
    /// byte. Read a signed field this SDK does not model yet from here rather
    /// than waiting for a release.
    public let rawPayload: Data
}

/// A machine file that verified, and the key it verified under. See
/// `VerifiedLicenseFile` for why this is a struct.
public struct VerifiedMachineFile: Sendable {
    /// The decoded machine.
    public let machine: Machine
    /// The claims carried inside the signed bytes.
    public let claims: LicenseFileClaims
    /// The key the signature verified under.
    public let key: TamgaSigningKey
    /// The decrypted (or base64-decoded) JSON the signature covers.
    public let rawPayload: Data
}

// MARK: - License files

extension LicenseFile {
    /// Verifies against a key set rather than a single key, so a file signed
    /// before a key rotation still verifies -- and a file signed by a key the
    /// set does not contain is reported as such instead of as a forgery.
    ///
    /// Licence and machine files are both signed with the account's active
    /// ML-DSA-87 key, and their `kid` names it.
    ///
    /// Everything else matches
    /// `verifyWithClaims(publicKey:licenseKey:now:)`: the signature must pass,
    /// the payload is decrypted or plain-decoded, and the signed `exp` claim is
    /// enforced against `now`. The key that verified comes back too, so a
    /// caller can tell an active key from a retired one -- a file that only
    /// verifies under a retired key is authentic, and is also a signal that
    /// whatever issued it is overdue for a fresh checkout.
    ///
    /// - Throws: `TamgaSigningKeyError.signatureVerificationFailed` when no key
    ///   in the set verifies the file, `TamgaSigningKeyError.noUsableSigningKey`
    ///   when the set holds no usable ML-DSA-87 key at all, and otherwise exactly
    ///   what `verifyWithClaims(publicKey:licenseKey:now:)` throws after the
    ///   signature has passed.
    public func verifyWithClaims(
        signingKeys: [TamgaSigningKey],
        licenseKey: String,
        now: Int64,
        options: LicenseVerifyOptions = LicenseVerifyOptions()
    ) throws -> VerifiedLicenseFile {
        var effective = options
        effective.now = now
        return try verifyWithClaims(
            signingKeys: signingKeys, licenseKey: licenseKey, options: effective)
    }

    /// As above, with the clock taken from `options.now` (the system clock when
    /// that is `nil`).
    public func verifyWithClaims(
        signingKeys: [TamgaSigningKey],
        licenseKey: String,
        options: LicenseVerifyOptions
    ) throws -> VerifiedLicenseFile {
        try validateAlgorithm()

        let match = try SigningKeySelection.resolve(
            keys: signingKeys,
            // `validateAlgorithm` above is the only thing `verify` throws for,
            // and it has already passed, so this cannot swallow a real error.
            verify: { (try? verify(publicKey: $0)) == true }
        )

        let verified = try verifiedPayload(
            publicKey: match.publicKey, licenseKey: licenseKey,
            now: options.resolvedNow, options: options)
        return VerifiedLicenseFile(
            license: verified.license, claims: verified.claims, key: match.key,
            rawPayload: verified.rawPayload)
    }

    /// As `verifyWithClaims(signingKeys:licenseKey:now:)`, taking the current
    /// time from the system clock and returning only the licence.
    ///
    /// Prefer the claims-returning form where a trusted timestamp is
    /// available: on an offline path the local clock is under the attacker's
    /// control by definition.
    public func verifyAndDecrypt(
        signingKeys: [TamgaSigningKey],
        licenseKey: String,
        options: LicenseVerifyOptions = LicenseVerifyOptions()
    ) throws -> License {
        try verifyWithClaims(
            signingKeys: signingKeys, licenseKey: licenseKey, options: options
        ).license
    }
}

// MARK: - Machine files

extension MachineFile {
    /// Verifies against a key set rather than a single key, so a file signed
    /// before a key rotation still verifies. See
    /// `LicenseFile.verifyWithClaims(signingKeys:licenseKey:now:options:)`.
    ///
    /// `scheme` is the licence's own `scheme`: `.none` (unset) and
    /// `.mlDsa87Sign` verify, an unrecognised scheme is refused.
    ///
    /// - Throws: `TamgaCheckoutError.schemeNotSupported` for an unrecognised
    ///   `scheme`, plus everything
    ///   `LicenseFile.verifyWithClaims(signingKeys:licenseKey:now:)` throws and
    ///   everything `verifyWithClaims(scheme:publicKey:licenseKey:fingerprint:now:)`
    ///   throws.
    public func verifyWithClaims(
        signingKeys: [TamgaSigningKey],
        scheme: LicenseScheme,
        licenseKey: String,
        fingerprint: String,
        now: Int64
    ) throws -> VerifiedMachineFile {
        try verifyWithClaims(
            signingKeys: signingKeys, scheme: scheme, licenseKey: licenseKey,
            fingerprint: fingerprint, options: MachineVerifyOptions(now: now))
    }

    /// As above, with the caller's requirements. The clock is `options.now`, or
    /// the system clock when that is `nil`.
    public func verifyWithClaims(
        signingKeys: [TamgaSigningKey],
        scheme: LicenseScheme,
        licenseKey: String,
        fingerprint: String,
        options: MachineVerifyOptions
    ) throws -> VerifiedMachineFile {
        _ = try validatedAlgorithm(scheme: scheme)

        let match = try SigningKeySelection.resolve(
            keys: signingKeys, verify: { verifySignature(publicKey: $0) })

        let verified = try verifiedPayload(
            scheme: scheme,
            publicKey: match.publicKey,
            credentials: OfflineCredentials(licenseKey: licenseKey, fingerprint: fingerprint),
            options: options
        )
        return VerifiedMachineFile(
            machine: verified.machine, claims: verified.claims, key: match.key,
            rawPayload: verified.rawPayload)
    }

    /// As `verifyWithClaims(signingKeys:scheme:licenseKey:fingerprint:now:)`,
    /// taking the current time from the system clock and returning only the
    /// machine.
    public func verifyAndDecrypt(
        signingKeys: [TamgaSigningKey],
        scheme: LicenseScheme,
        licenseKey: String,
        fingerprint: String,
        options: MachineVerifyOptions = MachineVerifyOptions()
    ) throws -> Machine {
        try verifyWithClaims(
            signingKeys: signingKeys, scheme: scheme, licenseKey: licenseKey,
            fingerprint: fingerprint, options: options
        ).machine
    }
}
