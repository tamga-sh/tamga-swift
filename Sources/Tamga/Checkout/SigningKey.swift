import Crypto
import Foundation

/// One public signing key an account has held, current or retired.
///
/// The point of this type is key rotation. The account keeps every key it has
/// ever used (`account_signing_keys`, `signing_keys.rs`), and a file signed
/// before a rotation verifies only under the key that signed it, so a verifier
/// holds the whole set. Files and proofs try each usable key, retired ones
/// included, without reading the `kid` they claim; a signed validation reply is
/// checked only with the active key whose id, computed from its SPKI, equals the
/// reply's `keyid`. See `LicenseFile.verifyWithClaims(signingKeys:licenseKey:now:)`.
///
/// **The key set an application verifies against must be compiled into its
/// build.** The memberwise initializer and `mlDsa87(publicKey:)` are there so a
/// caller can embed keys as constants or a bundled resource. An app on a
/// customer's machine must never merge keys fetched at runtime into that set --
/// `TamgaClient.listSigningKeys()` is for vendor backends and tooling (see the
/// trust-anchor rule on it): a fetched key lets a rogue host, a TLS-intercepting
/// proxy or an edited config sign any licence. Rotation is handled by shipping
/// the new public key in a release before the account rotates, and keeping
/// retired keys in the set.
public struct TamgaSigningKey: Equatable, Sendable {
    /// The `algorithm` value of every key the server publishes: ML-DSA-87 is
    /// the only signature Tamga produces. A key with any other `algorithm` is
    /// never used to verify anything.
    public static let mlDsa87Algorithm = "ml_dsa_87"

    /// Wire `status` for the key currently signing new files. At most one per
    /// algorithm, enforced by a partial unique index.
    public static let activeStatus = "active"

    /// Wire `status` for a key kept for verification only.
    public static let retiredStatus = "retired"

    /// The key's id -- the JSON:API resource `id`, and the value an offline
    /// file's `kid` claim names.
    ///
    /// The server derives it from `publicKey` by the rule `keyId(forPublicKey:)`
    /// implements, so it is checkable rather than merely trusted; see
    /// `keyIdIsSelfConsistent`.
    public let kid: String

    /// The signing algorithm: `ml_dsa_87` (`mlDsa87Algorithm`).
    public let algorithm: String

    /// The public key, **exactly as the server publishes it**: standard base64
    /// of the 2614-byte ML-DSA-87 `SubjectPublicKeyInfo` DER (the fixed 22-byte
    /// prefix `30820a32300b060960864801650304031303820a2100`, then the 2592-byte
    /// raw key). Use `publicKeyBytes` for the decoded form.
    ///
    /// GOTCHA: this is the one camelCase field in an otherwise snake_case
    /// attribute bag (`accounts/serializer.rs:110-111`, an explicit
    /// `#[serde(rename)]`). The shared decoder's snake-case conversion leaves a
    /// key with no underscores alone, so it lands here without a custom
    /// `CodingKeys`, but do not generalise the casing to its neighbours.
    public let publicKey: String

    /// `active` or `retired` (`activeStatus` / `retiredStatus`), or empty when
    /// the server sent none. Only exactly `active` makes a key live.
    ///
    /// Deliberately a `String` and not an enum. The column's `CHECK` admits
    /// exactly those two today, but this fleet has been bitten by closed enums
    /// over wire values before, and an unknown future status must not fail a
    /// whole decode.
    public let status: String

    /// When the key was created. Wire name `created`.
    public let created: Date?

    /// When the key was retired, or `nil` while it is active. Wire name
    /// `retired`, and **absent rather than null** when unset -- the server
    /// skips the key entirely (`#[serde(skip_serializing_if = "Option::is_none")]`).
    public let retired: Date?

    /// Creates a key record.
    ///
    /// Public so a caller can embed keys in the build -- a constant or a bundled
    /// file. Not a way to feed in keys the app fetched at runtime; see the
    /// trust-anchor rule on `TamgaClient.listSigningKeys()`.
    public init(
        kid: String,
        algorithm: String = TamgaSigningKey.mlDsa87Algorithm,
        publicKey: String,
        status: String = TamgaSigningKey.activeStatus,
        created: Date? = nil,
        retired: Date? = nil
    ) {
        self.kid = kid
        self.algorithm = algorithm
        self.publicKey = publicKey
        self.status = status
        self.created = created
        self.retired = retired
    }

    /// Builds an ML-DSA-87 key record from the published public key alone,
    /// deriving `kid` locally.
    ///
    /// The intended way to pin a key: a caller who has the public key does not
    /// also need to be told its id, because the id is a function of the key.
    /// A string that is not the base64 of an ML-DSA-87 SPKI gets an empty
    /// `kid` and is never used to verify anything (key selection drops it as
    /// unusable).
    public static func mlDsa87(publicKey: String, status: String = TamgaSigningKey.activeStatus)
        -> TamgaSigningKey {
        TamgaSigningKey(
            kid: keyId(forPublicKey: publicKey) ?? "",
            algorithm: mlDsa87Algorithm,
            publicKey: publicKey,
            status: status
        )
    }

    /// The stable short id of a public key: the first **eight bytes** of
    /// `SHA-384` over the key's **SPKI DER bytes**, lowercase hex -- sixteen
    /// hex characters. Mirrors the server's `key_id_from_spki`
    /// (`shared/crypto/key_material.rs`).
    ///
    /// The two details most easily got wrong: the hash covers the decoded DER
    /// (all 2614 bytes, prefix included) -- not the base64 text, and not the raw
    /// 2592-byte key -- and it is eight *bytes*, not eight characters.
    ///
    /// - Returns: `nil` when `publicKey` is not standard base64 of a 2614-byte
    ///   ML-DSA-87 SPKI.
    public static func keyId(forPublicKey publicKey: String) -> String? {
        guard let der = Data(base64Encoded: publicKey), MlDsa87.rawPublicKey(fromSPKI: der) != nil else {
            return nil
        }
        return MlDsa87.keyId(forSPKI: der)
    }

    /// This key's id as computed locally from `publicKey`, or `nil` when
    /// `publicKey` is not a valid ML-DSA-87 SPKI.
    public var computedKeyId: String? { Self.keyId(forPublicKey: publicKey) }

    /// Whether the server-published `kid` matches the one derived from
    /// `publicKey`.
    ///
    /// A `false` here is worth reporting upstream; it is not something a client
    /// can fix. The served `kid` is never used: files and proofs try every
    /// usable key, a signed reply picks its key by the id *computed* from the
    /// SPKI (`computedKeyId`), and a key set built by
    /// `TamgaClient.listSigningKeys()` already drops an entry whose served id
    /// disagrees with its key.
    public var keyIdIsSelfConsistent: Bool { computedKeyId == kid }

    /// The decoded public key bytes (the SPKI DER), or `nil` if `publicKey` is
    /// not valid base64. This is what `LicenseFile.verify(publicKey:)` and
    /// `MachineFile.verify(scheme:publicKey:)` take.
    public var publicKeyBytes: Data? { Data(base64Encoded: publicKey) }

    /// Whether this record can verify anything: algorithm `ml_dsa_87` and a
    /// public key that is a well-formed ML-DSA-87 SPKI.
    var isUsableMlDsa87: Bool {
        algorithm == Self.mlDsa87Algorithm
            && publicKeyBytes.flatMap(MlDsa87.rawPublicKey(fromSPKI:)) != nil
    }

    /// Whether this key may still be signing: `status` is exactly `active` and
    /// there is no `retired` date. An allowlist, so a missing, unknown or
    /// differently cased status is not live. Signed validation replies verify
    /// only under a live key; files and proofs accept every key in the set.
    /// A pinned key built with the default status is live.
    public var isLive: Bool { status == Self.activeStatus && retired == nil }

    /// Whether this key is not live (see `isLive`) -- verification only, no
    /// longer signing.
    public var isRetired: Bool { !isLive }
}

/// Failures of the key-set entry points: the key-set overloads of
/// `LicenseFile`/`MachineFile` verification, `TamgaOffline` and
/// `MachineProof.verifyV3`. The single-key entry points throw
/// `TamgaCheckoutError.signatureVerificationFailed` instead.
///
/// ```swift
/// do {
///     let license = try file.verifyAndDecrypt(signingKeys: keys, licenseKey: key)
/// } catch TamgaSigningKeyError.signatureVerificationFailed(let tried) {
///     // No key this build carries verifies the file: forged, corrupted, or
///     // signed by a key the build does not carry. Ship a build with the new
///     // key; do not fetch keys at runtime and trust them.
/// }
/// ```
public enum TamgaSigningKeyError: Error, Equatable {
    /// The key set held nothing that could verify anything: it was empty, or
    /// every entry was for another algorithm, or none decoded as an ML-DSA-87
    /// SPKI. Embed the account's published key with
    /// `TamgaSigningKey.mlDsa87(publicKey:)`.
    ///
    /// The associated value lists the ids that were present but unusable.
    case noUsableSigningKey(available: [String])

    /// No usable key in the set verified the signature. The associated value
    /// lists the ids of the keys that were tried.
    ///
    /// There is deliberately no "signed by an unknown key" variant: telling
    /// the two apart would mean decoding, and for an encrypted file
    /// decrypting, a payload no trusted key has vouched for.
    case signatureVerificationFailed(available: [String])
}

extension TamgaSigningKeyError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .noUsableSigningKey(let available):
            return "No usable ML-DSA-87 signing key was supplied"
                + (available.isEmpty ? " (the key set was empty)." : " (had: \(available.joined(separator: ", "))).")
        case .signatureVerificationFailed(let available):
            return "Signature verification failed under every key in the set"
                + " (tried: \(available.joined(separator: ", ")))."
        }
    }
}
