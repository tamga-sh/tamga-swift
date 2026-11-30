import Foundation

/// `Errors.swift`
///
/// Two error families, deliberately distinct:
///
/// - `TamgaError` below covers live API calls made through `TamgaClient`.
/// - `TamgaCheckoutError` further down covers parsing, verifying and
///   decrypting an already-issued offline file or proof, which needs no
///   network at all.
///
/// A caller deciding whether to fall back to offline verification wants that
/// distinction, and within `TamgaError` wants the further distinction between
/// `.transport` (no response arrived, which says nothing about the license) and
/// `.api` (the server answered, and its answer is authoritative).

/// An error from a live API call.
public enum TamgaError: Error, Sendable {
    /// The server returned a non-2xx response.
    ///
    /// Match on `error.code`, which is stable and server-documented. Never
    /// match on `detail`, which is human-readable text that may be reworded
    /// between server versions.
    case api(APIError)

    /// The request never produced an HTTP response -- a connection failure, a
    /// timeout, a TLS error, or a cancelled retry backoff.
    ///
    /// This says nothing about the license itself, unlike `.api`.
    case transport(message: String, underlying: (any Error)?)

    /// The server answered with something this SDK could not decode as either
    /// a valid response or a JSON:API error document.
    ///
    /// `underlying` keeps the original typed `DecodingError`, whose coding path
    /// says which field failed. Stringifying it here would leave a caller's
    /// error reporting nothing structured to work with.
    case malformedResponse(message: String, underlying: (any Error)?)

    /// An activation found the license over a policy limit.
    ///
    /// **Whether the machine still exists depends on which call threw, and the
    /// rule is "roll back only what this call created".**
    ///
    /// - `TamgaClient.activateMachine` created the machine, so it deletes it
    ///   before throwing -- a rejected activation must not leave an orphaned
    ///   row consuming a seat. The exception is a create-time `422` limit
    ///   rejection, where the server refused before writing a row and there is
    ///   nothing to roll back.
    /// - `TamgaClient.reactivateMachine` may instead have adopted a machine
    ///   that already existed. **That one is never deleted**: it predates the
    ///   call, and surrendering a seat the caller never offered up is not a
    ///   rollback.
    ///
    /// The meta identifies which limit was hit either way.
    case machineOverLimit(ValidationMeta)

    /// `TamgaClient.activateMachine` created the machine, then the validation
    /// call itself failed -- a network error or an unrelated server fault, not
    /// a verdict about the license.
    ///
    /// **The machine still exists.** Whether it is permitted is unknown, so
    /// deleting it would destroy a seat on the strength of a transient error.
    /// The machine is handed back instead: retry the validation, or delete it
    /// with `deleteMachine(_:)`.
    ///
    /// This matches `tamga-go` and `tamga-java`
    /// (`TamgaActivationValidationException.machine()`): a failed validate
    /// call is not a verdict about the licence, so the machine is handed back
    /// on the error rather than rolled back.
    case activationValidationFailed(machine: Machine, underlying: any Error)

    /// The activation's validation came back with a verdict other than `VALID`
    /// (for example `SUSPENDED`, `EXPIRED` or `PRODUCT_SCOPE_MISMATCH`), so the
    /// machine this call created was deleted again and no seat is held.
    ///
    /// `rollbackError` is `nil` when the delete succeeded. When it is non-nil
    /// the delete **failed**: the machine still exists and holds a seat, and
    /// the caller has to remove it with `deleteMachine(_:)`. The over-limit
    /// codes keep their own `machineOverLimit` case when the rollback worked.
    case activationRejected(code: ValidationCode, detail: String?, rollbackError: (any Error)?)

    /// A validation reply carried signature headers that did not verify
    /// (`RESPONSE_SIGNATURE_INVALID`). The reply is discarded and never cached.
    case responseSignatureInvalid(reason: String)

    /// `ResponseSigning.require` was set and the reply carried no signature
    /// (`RESPONSE_SIGNATURE_MISSING`).
    case responseSignatureMissing

    /// A decoded JSON:API error object plus the response it arrived with.
    public struct APIError: Equatable, Sendable {
        /// The code used when the body is absent, unreadable, or not JSON:API.
        public static let unknownCode = "UNKNOWN"

        /// The stable error code. This is what callers should match on.
        public let code: String
        /// The HTTP status the error arrived with.
        public let httpStatus: Int
        /// Human-readable detail. Never match on this.
        public let detail: String?
        /// The short error title.
        public let title: String?
        /// The server-assigned error id.
        public let id: String?
        /// A JSON pointer identifying the offending request field.
        public let pointer: String?
        /// Diagnostic response headers, notably the request id worth logging.
        public let responseMetadata: ResponseMetadata
        /// The error object's `meta` members, scalars only and stringified;
        /// empty when the server sent none. Per-code: today only
        /// `FINGERPRINT_TAKEN` populates it (`machineId`), read through
        /// `TamgaError.conflictingMachineId`.
        public let meta: [String: String]

        /// Internal on purpose: the memberwise init is not API. `meta`
        /// defaults so every existing call site is unchanged.
        init(code: String, httpStatus: Int, detail: String?, title: String?, id: String?,
             pointer: String?, responseMetadata: ResponseMetadata, meta: [String: String] = [:]) {
            self.code = code
            self.httpStatus = httpStatus
            self.detail = detail
            self.title = title
            self.id = id
            self.pointer = pointer
            self.responseMetadata = responseMetadata
            self.meta = meta
        }
    }

    /// The stable error code, when this is an `.api` error.
    public var apiCode: String? {
        if case .api(let error) = self { return error.code }
        return nil
    }

    /// The HTTP status, when this is an `.api` error.
    public var httpStatus: Int? {
        if case .api(let error) = self { return error.httpStatus }
        return nil
    }
}

extension TamgaError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .api(let error):
            if let detail = error.detail {
                return "\(error.code): \(detail)"
            }
            return error.code
        case .transport(let message, _):
            return message
        case .malformedResponse(let message, _):
            return message
        case .machineOverLimit(let meta):
            return "Machine activation rolled back: over policy limit (\(meta.code.wireValue))."
        case .activationRejected(let code, let detail, let rollbackError):
            let base = "Machine activation rejected: \(code.wireValue)"
                + (detail.map { " (\($0))" } ?? "") + "."
            guard let rollbackError else { return base + " The machine was deleted again." }
            return base + " The rollback delete FAILED (\(rollbackError)); the machine still exists "
                + "and holds a seat."
        case .responseSignatureInvalid(let reason):
            return "RESPONSE_SIGNATURE_INVALID: \(reason)"
        case .responseSignatureMissing:
            return "RESPONSE_SIGNATURE_MISSING: the response carried no signature."
        case .activationValidationFailed(let machine, let underlying):
            return "Machine \(machine.id) was created, but validating the license failed: "
                + "\(underlying). The machine still exists."
        }
    }
}

/// `ErrorDocument.Entry`'s coding keys, kept at file scope rather than nested
/// inside `Entry` -- `Entry` is already nested inside `ErrorDocument`, and a
/// further-nested `CodingKeys` would be two levels deep.
private enum EntryCodingKeys: String, CodingKey {
    case id, status, code, title, detail, source, meta
}

/// The wire shape of a JSON:API error document.
struct ErrorDocument: Decodable {
    struct Source: Decodable {
        let pointer: String?
    }

    struct Entry: Decodable {
        let id: String?
        /// JSON:API renders this as a string; a JSON number is accepted too
        /// (D18) and rendered as its decimal text. Anything else reads as nil.
        let status: String?
        let code: String?
        let title: String?
        let detail: String?
        let source: Source?
        /// Scalar `meta` members, stringified. Nested values and nulls are
        /// dropped, and a `meta` that is not an object reads as empty --
        /// never as a decode failure, which would cost the code.
        let meta: [String: String]

        init(from decoder: any Decoder) throws {
            let container = try decoder.container(keyedBy: EntryCodingKeys.self)
            id = try container.decodeIfPresent(String.self, forKey: .id)
            code = try container.decodeIfPresent(String.self, forKey: .code)
            title = try container.decodeIfPresent(String.self, forKey: .title)
            detail = try container.decodeIfPresent(String.self, forKey: .detail)
            source = try container.decodeIfPresent(Source.self, forKey: .source)
            status = Self.decodeStatus(from: container)
            let scalars = try? container.decodeIfPresent([String: ErrorMetaScalar].self,
                                                          forKey: .meta)
            meta = scalars?.compactMapValues(\.stringValue) ?? [:]
        }

        private static func decodeStatus(
            from container: KeyedDecodingContainer<EntryCodingKeys>
        ) -> String? {
            if let text = try? container.decode(String.self, forKey: .status) {
                return text
            }
            if let number = try? container.decode(Int.self, forKey: .status) {
                return String(number)
            }
            return nil
        }
    }

    let errors: [Entry]?
}

/// One JSON scalar inside an error's `meta`, decoded leniently: strings,
/// booleans and numbers are kept; null, arrays and objects become
/// `.unsupported` and are dropped by the caller. Bool is tried before Int so
/// `true` never reads as `1` on a Foundation that bridges through NSNumber.
enum ErrorMetaScalar: Decodable {
    case string(String)
    case bool(Bool)
    case int(Int)
    case double(Double)
    case unsupported

    init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let value = try? container.decode(String.self) {
            self = .string(value)
        } else if let value = try? container.decode(Bool.self) {
            self = .bool(value)
        } else if let value = try? container.decode(Int.self) {
            self = .int(value)
        } else if let value = try? container.decode(Double.self) {
            self = .double(value)
        } else {
            self = .unsupported
        }
    }

    var stringValue: String? {
        switch self {
        case .string(let value): return value
        case .bool(let value): return String(value)
        case .int(let value): return String(value)
        case .double(let value): return String(value)
        case .unsupported: return nil
        }
    }
}

/// Errors thrown by `Checkout/LicenseFile.swift`, `Checkout/MachineFile.swift`,
/// and `Proof.swift`. Distinct from the (still-deferred) HTTP-facing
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
    /// `RSA_2048_JWT_RS256` (or any other scheme never implemented for a
    /// given file type) was requested explicitly.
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
    /// An offline proof's account, machine or dataset is not the expected one.
    case proofBindingMismatch(String)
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
        case .proofBindingMismatch(let field):
            return "The offline proof is not bound to the expected \(field)."
        }
    }
}
