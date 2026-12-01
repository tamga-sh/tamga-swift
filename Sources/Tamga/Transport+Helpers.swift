import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// `Transport`'s pure helpers: version sanitizing, path-segment encoding,
/// retry eligibility and backoff timing.
///
/// Split out of `Transport.swift` because they are the parts with no I/O in
/// them, and so the parts a test can drive directly.
extension Transport {
    /// Filters a `Tamga-Version` value to the server's accepted character set
    /// and length.
    ///
    /// Mirrors the server's own filter-then-truncate order exactly: disallowed
    /// characters are dropped rather than replaced, and only then is the result
    /// truncated. Truncating first would produce a different string.
    static func sanitizeVersion(_ version: String?) -> String {
        guard let version else { return "" }
        var out = ""
        for character in version {
            guard out.count < maxAPIVersionLength else { break }
            let allowed = character.isASCII
                && (character.isLetter || character.isNumber || character == "." || character == "-")
            if allowed {
                out.append(character)
            }
        }
        return out
    }

    /// Characters that may appear literally in a path segment: RFC 3986's
    /// unreserved set. Everything else, `/` very much included, is escaped.
    private static let unreservedPathCharacters: CharacterSet = {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return allowed
    }()

    /// Percent-encodes one path segment so it cannot escape its position.
    ///
    /// Encoding alone is not enough: `.` and `..` are unreserved characters, so
    /// a segment consisting only of dots survives escaping and is still a
    /// dot-segment that URL resolution collapses -- which is exactly how an id
    /// of `../../evil` reached a different endpoint. Such a segment has its
    /// dots percent-encoded so it stays an ordinary, literal path component.
    static func encodePathSegment(_ segment: String) throws -> String {
        guard !segment.isEmpty else {
            // A caller-supplied empty id would otherwise collapse to `//` and
            // come back as an opaque 404 rather than an actionable error.
            throw TamgaError.transport(message: "A path segment cannot be empty.", underlying: nil)
        }
        guard let escaped = segment.addingPercentEncoding(
            withAllowedCharacters: unreservedPathCharacters) else {
            // Fails closed. This is the one function standing between a
            // caller-supplied id and the request path, so it must not degrade
            // to something that merely looks harmless.
            throw TamgaError.transport(message: "A path segment could not be encoded.",
                                       underlying: nil)
        }
        if escaped.allSatisfy({ $0 == "." }) {
            return String(repeating: "%2E", count: escaped.count)
        }
        return escaped
    }

    /// Whether a request is safe to repeat after a 429.
    static func isRetryable(method: String, path: String) -> Bool {
        if method == "GET" { return true }
        guard method == "POST" else { return false }
        return retryablePostSuffixes.contains { path.hasSuffix($0) }
    }

    /// Reads `Retry-After` as delta-seconds, returning `nil` when absent or
    /// unusable.
    ///
    /// The HTTP-date form is ignored deliberately. The server sends seconds,
    /// and misreading a date as a duration would be far worse than falling back
    /// to local backoff.
    static func parseRetryAfterSeconds(_ headerValue: String?) -> Int? {
        guard let trimmed = headerValue?.trimmingCharacters(in: .whitespaces), !trimmed.isEmpty,
              let seconds = Int(trimmed), seconds >= 0
        else {
            return nil
        }
        return seconds
    }

    /// How long to wait before the retry numbered `attempt`, zero-based.
    ///
    /// Prefers the server's `Retry-After` -- it knows when the bucket refills --
    /// but caps it, so a misconfigured or hostile proxy cannot park the caller
    /// for an hour on one header. Otherwise exponential backoff with jitter,
    /// because a fleet that all retries on the same schedule reconverges into
    /// the spike it was backing off from.
    static func retryDelayMilliseconds(attempt: Int, retryAfterSeconds: Int?,
                                       jitterMilliseconds: UInt64) -> UInt64 {
        if let retryAfterSeconds {
            return UInt64(min(retryAfterSeconds, maxRetryAfterSeconds)) * 1000
        }
        let shift = min(attempt, maxBackoffShift)
        return (UInt64(1) << UInt64(shift)) * 1000 + jitterMilliseconds
    }
}

extension Transport {
    /// Strips the request URL out of a transport error.
    ///
    /// `.queryParameter` authentication puts the credential in the query string,
    /// and `URLError` and `NSError` both carry the failing URL -- query and all
    /// -- in `userInfo`, where `String(describing:)`, `dump` and a crash report
    /// will print it. The error is rebuilt without those keys, recursively
    /// through `NSUnderlyingError`.
    static func withoutRequestURL(_ error: any Error) -> any Error {
        let nsError = error as NSError
        let urlKeys: Set<String> = [
            NSURLErrorFailingURLErrorKey, NSURLErrorFailingURLStringErrorKey, "NSErrorFailingURLKey",
            "NSErrorFailingURLStringKey", "_NSURLErrorFailingURLSessionTaskErrorKey",
            "_NSURLErrorRelatedURLSessionTaskErrorKey"
        ]
        var userInfo = nsError.userInfo.filter { !urlKeys.contains($0.key) }
        if let underlying = userInfo[NSUnderlyingErrorKey] as? any Error {
            userInfo[NSUnderlyingErrorKey] = withoutRequestURL(underlying)
        }
        if let description = userInfo[NSLocalizedDescriptionKey] as? String {
            userInfo[NSLocalizedDescriptionKey] = description.replacingOccurrences(
                of: #"\?[^\s"')]*"#, with: "", options: .regularExpression)
        }
        return NSError(domain: nsError.domain, code: nsError.code, userInfo: userInfo)
    }
}

extension Transport {
    /// Which shape of route a request is for.
    ///
    /// One value rather than two independent flags, because the two properties are
    /// not independent: the only route that skips the account prefix is also the
    /// only one that must skip the credential, and "account-scoped but anonymous"
    /// is not a combination that exists.
    enum RouteScope: Equatable, Sendable {
        /// Under `/v1/accounts/{accountId}`, carrying the configured credential.
        /// Every route but one.
        case account

        /// A bare `/v1/...` path on the public route list, sent **with no
        /// credential at all**. Only `GET /v1/health`.
        ///
        /// **The anonymity is a correctness requirement, not a saving.** The
        /// server's auth middleware resolves the request's credential *before* it
        /// consults the public-route list, and propagates a resolution failure with
        /// `?` -- so an unusable credential rejects a public route just as hard as a
        /// private one (`require_auth.rs:120-127`).
        ///
        /// Whether resolution even runs for a path with no `{account_id}` segment
        /// depends on the server's mode, and the dangerous one is the default.
        /// In **multiplayer** the account id comes from the path, `/v1/health` has
        /// none, and resolution short-circuits to "unauthenticated" before touching
        /// the database (`context.rs:293-297`). In **singleplayer** -- which is the
        /// `#[default]` (`config.rs:11-12`) -- the account id comes from
        /// configuration instead, so it is present for *every* path including this
        /// one, the credential really is looked up, and a licence key under a
        /// default policy comes back as
        /// `Err(401 LICENSE_NOT_ALLOWED)` (`license_lookup.rs:83-84`) because
        /// `authentication_strategy` defaults to `TOKEN`.
        ///
        /// The result would be a health probe that fails for exactly the callers
        /// whose credential is the thing in question -- destroying the one property
        /// that makes it worth calling. Sending nothing costs nothing: the route is
        /// public, returns no account data, and is exempt from the host check.
        ///
        /// This is a deliberate exception to the fleet contract's "credentials are
        /// always sent" rule, and the only one.
        case publicRoot

        /// Whether a request on this route carries the configured credential.
        var sendsCredential: Bool { self == .account }
    }
}

extension Transport {
    /// Converts a non-2xx response into a `TamgaError.api`.
    ///
    /// The body is untrusted input from the network. An unreadable body, a
    /// non-JSON:API body, and an empty `errors` array all degrade to a
    /// synthetic `UNKNOWN` code rather than throwing a decode failure that
    /// would mask the real HTTP status.
    func throwIfError(data: Data, response: HTTPURLResponse) throws {
        guard !(200..<300).contains(response.statusCode) else { return }

        let metadata = ResponseMetadata(response: response)
        let entry = (try? JSONDecoder().decode(ErrorDocument.self, from: data))?.errors?.first

        throw TamgaError.api(TamgaError.APIError(
            code: entry?.code.flatMap { $0.isEmpty ? nil : $0 } ?? TamgaError.APIError.unknownCode,
            httpStatus: response.statusCode,
            detail: entry?.detail,
            title: entry?.title,
            id: entry?.id,
            pointer: entry?.source?.pointer,
            responseMetadata: metadata,
            meta: entry?.meta ?? [:]
        ))
    }
}

// MARK: - Redaction

/// Redacts the whole transport rather than relying on `AuthTransport`'s own
/// redaction alone.
///
/// A parent struct with no description of its own is rendered by reflecting
/// over its stored properties, so `Transport` would otherwise expose its
/// `auth` field for `dump` to walk. Redacting at both levels means neither one
/// has to be the only thing standing between a credential and a log line.
extension Transport: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    var description: String { "Transport(host: \(host), accountId: \(accountId), auth: <redacted>)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: []) }
}

// MARK: - Signed replies

extension Transport {
    /// A fresh nonce per request, set on `request`; the reply must echo it.
    /// Retries after a 429 reuse it, which is sound: the 429 reply is never
    /// verified or accepted, so no signed reply for this nonce exists before the
    /// one that is. The body hashed later is `request.httpBody`: the bytes
    /// that go on the wire, with no compression applied after.
    func signedRequest(
        for request: inout URLRequest, method: String, signResponse: Bool
    ) -> (signing: ResponseSigning, info: SignedRequestInfo)? {
        guard signResponse, let signing = responseSigning else { return nil }
        let info = SignedRequestInfo(
            method: method, url: request.url, nonce: nonceGenerator(), body: request.httpBody)
        request.setValue(ResponseSignatureVerifier.acceptHeader(nonce: info.nonce),
                         forHTTPHeaderField: "Tamga-Accept-Signature")
        // A signed reply carries no content-coding, so its digest is over exactly the
        // bytes received. URLSession offers `gzip, deflate` by default and decodes a
        // coded reply before the SDK sees it, which would let a middlebox change what
        // is hashed; ask for the identity coding instead.
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        return (signing, info)
    }

    /// `require` covers 2xx replies only: the server guarantees a signature there
    /// and nowhere else. An error reply that does carry signature headers is
    /// still verified.
    func verifySignature(
        response: HTTPURLResponse, body: Data, signed: (signing: ResponseSigning, info: SignedRequestInfo)?
    ) throws {
        guard let signed else { return }
        let isSuccess = (200..<300).contains(response.statusCode)
        try ResponseSignatureVerifier.verify(
            response: response, body: body, request: signed.info,
            signing: isSuccess ? signed.signing : ResponseSigning(keySet: signed.signing.keySet))
    }
}
