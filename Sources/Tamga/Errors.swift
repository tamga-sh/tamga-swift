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
    /// The one exception is `HEARTBEAT_NOT_STARTED`: a machine created a moment
    /// ago cannot have pinged yet, so that verdict keeps the machine and the call
    /// returns as for `VALID`; start the heartbeat. The over-limit codes keep
    /// their own `machineOverLimit` case.
    case activationRejected(code: ValidationCode, detail: String?)

    /// `ACTIVATION_ROLLBACK_FAILED`: the verdict was a rejection **and** deleting
    /// the machine this call created failed. The machine still exists and holds a
    /// seat: remove it with `deleteMachine(_:)`. Carries both failures.
    case activationRollbackFailed(code: ValidationCode, detail: String?, rollbackError: any Error)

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
        case .activationRejected(let code, let detail):
            return "Machine activation rejected: \(code.wireValue)"
                + (detail.map { " (\($0))" } ?? "") + ". The machine was deleted again."
        case .activationRollbackFailed(let code, let detail, let rollbackError):
            return "ACTIVATION_ROLLBACK_FAILED: activation rejected with \(code.wireValue)"
                + (detail.map { " (\($0))" } ?? "") + ", and deleting the machine FAILED (\(rollbackError)); "
                + "it still exists and holds a seat."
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
