import Foundation

/// Errors thrown by `Checkout/LicenseFile.swift`, `Checkout/MachineFile.swift`,
/// and `ProofV3.swift`. Distinct from the (still-deferred) HTTP-facing
/// `TamgaError` above -- these describe failures in parsing/verifying/
/// decrypting an already-issued offline file or proof, not a live API call.
public enum TamgaCheckoutError: Error, Equatable {
    /// The PEM envelope or inner JSON is malformed.
    case offlineFileFormat(String)
    /// Signature verification failed -- the file may be forged or corrupted.
    case signatureVerificationFailed
    /// Decryption failed AFTER a successful signature check -- almost always
    /// the wrong license key (license files) or the wrong license
    /// key/fingerprint pair (machine files), occasionally payload
    /// corruption. Kept distinct from `signatureVerificationFailed` so a
    /// caller can react differently ("check your license key" vs. "this
    /// file may be forged/tampered") -- unlike a network-facing oracle,
    /// there's no adversary benefit to collapsing the two for a file the
    /// user already has in hand.
    case decryptionFailed(String)
    /// The certificate's `alg` field, or a caller-supplied scheme, isn't
    /// recognized.
    case unsupportedAlgorithm(String)
    /// The file's signature verified, but its signed `exp` claim has passed --
    /// an authentic license file that has simply run out.
    ///
    /// Its own case on purpose: a caller that cannot tell "expired" from
    /// "forged" either warns the user about tampering when their trial merely
    /// ended, or treats a forgery as a renewal prompt. The associated value is
    /// the `exp` claim, seconds since the Unix epoch.
    case expired(Int64)
    /// The licence declares a signing scheme other than `ML_DSA_87_SIGN` (or
    /// unset) -- one this SDK cannot verify.
    case schemeNotSupported(String)
    /// Client-side mirror of the server's `422 TTL_INVALID` **on the checkout
    /// routes only** -- the artifact download's equivalent is spelled
    /// `PRESIGN_TTL_INVALID` and is a different limit; see
    /// `TamgaAPIErrorCode.presignTTLInvalid`. `ttl` must be
    /// `> 0 && <= 31536000` (365 days).
    case ttlInvalid(String)

    // MARK: Binding and policy errors (offline files and proofs)

    /// `PRODUCT_MISMATCH`: the signed `product_id` is not the expected one.
    case productMismatch(expected: String, actual: String)
    /// `POLICY_MISMATCH`: the signed `policy_id` is not in the expected set, or a
    /// machine file's policy is not its licence's.
    case policyMismatch(expected: [String], actual: String?)
    /// `LICENSE_MISMATCH`: a machine file (or proof) belongs to another licence.
    case licenseMismatch(expected: String, actual: String?)
    /// `FINGERPRINT_MISMATCH`: the signed machine fingerprint is not this
    /// machine's. This is what stops a plain `.machine` file being copied.
    case fingerprintMismatch
    /// `LICENSE_KEY_MISMATCH`: a plain `.lic` file's signed key is not the key
    /// the caller supplied.
    case licenseKeyMismatch
    /// `ENCRYPTION_REQUIRED`: `requireEncrypted` was set and the file is plain.
    case encryptionRequired
    /// `EXPIRY_REQUIRED`: `requireExpiry` was set and the file carries no `exp`.
    case expiryRequired
    /// `FILE_NOT_YET_VALID`: the signed `iat` is more than 60 seconds ahead of
    /// the clock. The clock-rollback signal.
    case fileNotYetValid(iat: Int64)
    /// `LICENSE_SUSPENDED`. Carries the verified licence and claims so an app
    /// with a grace period can keep reading the signed limits.
    case licenseSuspended(License, LicenseFileClaims)
    /// `LICENSE_EXPIRED`: the licence's own `expiry` (not the file's `exp`) is
    /// more than 60 seconds in the past. Carries the verified licence and claims.
    case licenseExpired(License, LicenseFileClaims)
    /// `ENTITLEMENTS_MISSING`: the signed entitlement codes lack these.
    case entitlementsMissing([String])
    /// `ENTITLEMENTS_UNAVAILABLE`: entitlements were required but the file
    /// carries no signed `entitlements` field (an older server). Fails closed.
    case entitlementsUnavailable
    /// `PROOF_TOO_OLD`: the offline proof is older than the allowed `maxAge`.
    case proofTooOld(issuedAt: Int64)
    /// `PROOF_NOT_YET_VALID`: the proof's `iat` is more than 60 seconds ahead.
    case proofNotYetValid(issuedAt: Int64)
    /// `PROOF_MISMATCH`: an offline proof's account, machine, fingerprint or dataset is
    /// not the expected one. The associated value names which. (A wrong licence
    /// or product stays `licenseMismatch` / `productMismatch`.)
    case proofMismatch(String)
    /// A caller-supplied verification input is out of range: a negative or
    /// absurdly large clock, or a negative proof `maxAge`. Refused rather than
    /// clamped, because either would quietly widen what verifies.
    case invalidArgument(String)
}

extension TamgaCheckoutError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .offlineFileFormat(let message):
            return message
        case .signatureVerificationFailed:
            return "Signature verification failed -- the file may be forged or corrupted."
        case .decryptionFailed(let message):
            return message
        case .unsupportedAlgorithm(let message):
            return message
        case .expired(let exp):
            return "License file expired at unix timestamp \(exp)."
        case .schemeNotSupported(let message):
            return message
        case .ttlInvalid(let message):
            return message
        case .productMismatch(let expected, let actual):
            return "PRODUCT_MISMATCH: signed product \(actual) is not the expected \(expected)."
        case .policyMismatch(let expected, let actual):
            return "POLICY_MISMATCH: signed policy \(actual ?? "nil") is not in \(expected)."
        case .licenseMismatch(let expected, let actual):
            return "LICENSE_MISMATCH: signed license \(actual ?? "nil") is not the expected \(expected)."
        case .fingerprintMismatch:
            return "FINGERPRINT_MISMATCH: the file was issued for a different machine."
        case .licenseKeyMismatch:
            return "LICENSE_KEY_MISMATCH: the file was issued for a different license key."
        case .encryptionRequired:
            return "ENCRYPTION_REQUIRED: the file is not encrypted."
        case .expiryRequired:
            return "EXPIRY_REQUIRED: the file carries no expiry."
        case .fileNotYetValid(let iat):
            return "FILE_NOT_YET_VALID: issued-at \(iat) is in the future; the clock may have been rolled back."
        case .licenseSuspended:
            return "LICENSE_SUSPENDED: the license is suspended."
        case .licenseExpired:
            return "LICENSE_EXPIRED: the license has expired."
        case .entitlementsMissing(let missing):
            return "ENTITLEMENTS_MISSING: \(missing.joined(separator: ", "))."
        case .entitlementsUnavailable:
            return "ENTITLEMENTS_UNAVAILABLE: the file carries no signed entitlements."
        case .proofTooOld(let iat):
            return "PROOF_TOO_OLD: issued at \(iat)."
        case .proofNotYetValid(let iat):
            return "PROOF_NOT_YET_VALID: issued at \(iat)."
        case .proofMismatch(let field):
            return "PROOF_MISMATCH: the offline proof is not for the expected \(field)."
        case .invalidArgument(let message):
            return message
        }
    }
}
