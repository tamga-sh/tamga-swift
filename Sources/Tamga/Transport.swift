import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// URL assembly, auth, headers, rate-limit retry, and error mapping.
///
/// Callers do not use this directly -- build a `TamgaClient` instead.
///
/// **Path segments are never concatenated.** Every caller-supplied id is added
/// as its own percent-encoded path component, so an id containing a slash or a
/// dot-segment cannot escape its position in the path.
///
/// **Rate limiting is handled here, not by the caller.** HTTP 429 is live
/// server-side, and the calls an embedded licensing client makes on a timer --
/// validate, heartbeat ping, check-in -- sit inside the server's tight per-IP
/// budget. Without backoff one throttled request becomes a sustained burst that
/// keeps the bucket empty and never recovers.
struct Transport: Sendable {
    /// The `Tamga-Version` sent unless overridden. The server falls back to
    /// this same value when the header is absent, but this SDK always sends it
    /// explicitly so a server-side API revision cannot silently reshape
    /// responses underneath a released SDK.
    static let defaultAPIVersion = "1.8"

    /// Default number of retries for a rate-limited request.
    static let defaultMaxRetries = 3

    /// The `Origin` sent with a session-cookie credential when the caller
    /// names none -- the server's own `TAMGA_PORTAL_ORIGIN` default
    /// (`config.rs:256-258`).
    static let defaultPortalOrigin = "https://app.tamga.sh"

    /// Upper bound applied to a server-supplied `Retry-After`, in seconds.
    static let maxRetryAfterSeconds = 60

    /// Largest exponent used for backoff, so delay plateaus at 32s plus jitter.
    static let maxBackoffShift = 5

    /// Maximum accepted length of a sanitized `Tamga-Version` value.
    static let maxAPIVersionLength = 32

    /// Ceiling on how many bytes of a response body are accepted.
    ///
    /// Without a cap, a compromised endpoint can drive the embedding
    /// application out of memory simply by answering with a very large body.
    /// A timeout bounds how long a response may take, not how large it may be.
    /// 32 MiB is far above any legitimate response -- the largest thing this
    /// API returns is a checkout certificate measured in kilobytes.
    static let maxResponseBytes = 32 * 1024 * 1024

    /// The `POST` paths safe to repeat after a 429: effectively idempotent, and
    /// precisely the calls a client makes on a timer.
    ///
    /// Creates are deliberately absent. Retrying `POST /machines` risks a
    /// second activation burning a second seat, and only the caller knows
    /// whether that is acceptable.
    ///
    /// Matching is by suffix, not substring. `/actions/ping` therefore matches
    /// only a process ping; the two machine heartbeat actions are listed
    /// separately because their paths end differently.
    ///
    /// Both heartbeat actions are on the list. They are bare idempotent state
    /// writes -- ping is an unconditional `last_heartbeat_at = NOW()` and reset
    /// clears the same field -- so repeating one cannot burn a seat the way a
    /// repeated create can. Excluding them, as this SDK previously did, meant a
    /// throttled heartbeat was dropped silently and the machine fell past a
    /// window it had in fact tried to meet -- reporting `DEAD` from then until
    /// its next ping, and losing its row outright under a policy that requires
    /// heartbeats. That is a real risk here: the server buckets rate limits per
    /// route pattern, so an entire fleet shares one budget for `ping-heartbeat`
    /// and throttles itself.
    static let retryablePostSuffixes = [
        "/actions/validate",
        "/actions/validate-key",
        "/actions/check-in",
        "/actions/check-out",
        "/actions/ping",
        "/actions/ping-heartbeat",
        "/actions/reset-heartbeat"
    ]

    private let performer: any HTTPRequestPerforming
    private let host: String
    private let accountId: String
    private let apiVersion: String
    private let otp: String?
    private let userAgent: String
    private let auth: AuthTransport
    private let origin: String?
    private let maxRetries: Int
    private let maxResponseBytes: Int
    private let responseSigning: ResponseSigning?
    private let nonceGenerator: @Sendable () -> String
    /// Injected so retry backoff is deterministic under test. Returns the
    /// jitter to add, in milliseconds.
    private let jitterMilliseconds: @Sendable () -> UInt64

    init(
        performer: any HTTPRequestPerforming,
        host: String,
        accountId: String,
        apiVersion: String,
        otp: String?,
        userAgent: String,
        auth: AuthTransport,
        origin: String? = nil,
        maxRetries: Int,
        maxResponseBytes: Int = Transport.maxResponseBytes,
        responseSigning: ResponseSigning? = nil,
        nonceGenerator: @escaping @Sendable () -> String = ResponseSignatureVerifier.randomNonce,
        jitterMilliseconds: @escaping @Sendable () -> UInt64 = { UInt64.random(in: 0..<1000) }
    ) {
        self.responseSigning = responseSigning
        self.nonceGenerator = nonceGenerator
        self.performer = performer
        self.host = host
        self.accountId = accountId
        self.apiVersion = apiVersion
        self.otp = otp
        self.userAgent = userAgent
        self.auth = auth
        self.origin = origin
        self.maxRetries = maxRetries
        self.maxResponseBytes = maxResponseBytes
        self.jitterMilliseconds = jitterMilliseconds
    }

    /// The `Origin` this request should carry, or `nil` for no header.
    ///
    /// **Only the session-cookie credential gets one, and that narrowness is
    /// the point.** Cookie auth cannot work without it: `resolve_request_bearer`
    /// downgrades a cookie-bearing request whose `Origin` does not equal the
    /// server's configured `portal_origin` to *unauthenticated* and returns
    /// `Ok(None)` (`shared/auth/context.rs:277-289`), so the request then 401s
    /// on any non-public route with "no credentials" rather than "cookie
    /// rejected".
    ///
    /// Sending it on the other six transports would be a real regression, not
    /// dead weight: `GET /licenses/{id}/actions/validate` skips its
    /// `last_validated_at` write whenever the request carries an `Origin` at
    /// all (`quick_validate.rs:35-37`), and it does not care what the value is.
    /// A blanket `Origin` would silently stop `quickValidate` touching the
    /// licence -- which keeps a never-activated licence reporting `INACTIVE`
    /// and keeps the check-in-overdue worker firing against `created_at`
    /// forever.
    ///
    /// The comparison server-side is exact `HeaderValue` equality, so this must
    /// match `TAMGA_PORTAL_ORIGIN` byte for byte -- scheme, host, and port, no
    /// trailing slash.
    ///
    /// Note what this gate is and is not. `Origin` is set by the browser and
    /// unforgeable from page script, which makes the check a CSRF control for
    /// the portal. Nothing stops a non-browser client sending any value it
    /// likes, this one included, so satisfying the gate here is a
    /// configuration step and not a claim to any browser's authority.
    /// Whether the credential is a licence key, whose holders the server
    /// refuses plain checkout files.
    var usesLicenseKeyAuth: Bool {
        switch auth {
        case .licenseKey, .basicLicenseKey: return true
        default: return false
        }
    }

    private var originHeader: String? {
        guard case .sessionCookie = auth else { return nil }
        return origin ?? Self.defaultPortalOrigin
    }

    // MARK: - Requests

    /// - Parameter signResponse: ask for, and verify, a signed reply. Only the
    ///   three validation routes set it, and only does anything when the client
    ///   was configured with `ResponseSigning`.
    func getJSON(_ segments: [String], query: [URLQueryItem] = [],
                 signResponse: Bool = false) async throws -> Data {
        try await send(method: "GET", segments: segments, query: query, body: nil,
                       accept: "application/vnd.api+json", signResponse: signResponse)
    }

    /// Performs a `GET` whose route answers `204 No Content` as a meaningful
    /// verdict rather than as an error, returning `nil` for that case.
    ///
    /// Only the auto-update check needs this. Everywhere else a 2xx carries a
    /// body and an empty one is a fault; there, decoding failure is the right
    /// outcome and this method would hide it.
    func getJSONOrNoContent(_ segments: [String],
                            query: [URLQueryItem] = []) async throws -> Data? {
        let (data, status) = try await sendWithStatus(
            method: "GET", segments: segments, query: query, body: nil,
            accept: "application/vnd.api+json")
        return status == 204 ? nil : data
    }

    /// Requests a public path that is **not** under `/v1/accounts/{accountId}`,
    /// **anonymously**.
    ///
    /// Only `GET /v1/health` needs this, and it needs both halves. `segments` is
    /// the complete path after the host, so no account appears in it -- and no
    /// credential is attached, which is not an optimization but a correctness
    /// requirement. See `RouteScope.publicRoot`.
    func getRootJSON(_ segments: [String], query: [URLQueryItem] = []) async throws -> Data {
        try await send(method: "GET", segments: segments, query: query, body: nil,
                       accept: "application/json", scope: .publicRoot)
    }

    func postJSON(_ segments: [String], body: JSONValue?,
                  signResponse: Bool = false) async throws -> Data {
        try await send(method: "POST", segments: segments, query: [], body: body,
                       accept: "application/vnd.api+json", signResponse: signResponse)
    }

    func patchJSON(_ segments: [String], body: JSONValue?) async throws -> Data {
        try await send(method: "PATCH", segments: segments, query: [], body: body,
                       accept: "application/vnd.api+json")
    }

    func delete(_ segments: [String]) async throws {
        _ = try await send(method: "DELETE", segments: segments, query: [], body: nil,
                           accept: "application/vnd.api+json")
    }

    func getText(_ segments: [String], query: [URLQueryItem]) async throws -> String {
        let data = try await send(method: "GET", segments: segments, query: query, body: nil,
                                  accept: "application/octet-stream")
        return String(data: data, encoding: .utf8) ?? ""
    }

    private func send(method: String, segments: [String], query: [URLQueryItem],
                      body: JSONValue?, accept: String,
                      scope: RouteScope = .account, signResponse: Bool = false) async throws -> Data {
        try await sendWithStatus(method: method, segments: segments, query: query, body: body,
                                 accept: accept, scope: scope, signResponse: signResponse).0
    }

    private func sendWithStatus(method: String, segments: [String], query: [URLQueryItem],
                                body: JSONValue?, accept: String,
                                scope: RouteScope = .account,
                                signResponse: Bool = false) async throws -> (Data, Int) {
        let allSegments = scope == .account
            ? ["v1", "accounts", accountId] + segments
            : segments
        let encodedBody: Data? = try body.map { value in
            do {
                return try TamgaJSONCoding.encoder.encode(value)
            } catch {
                throw TamgaError.transport(message: "Failed to encode the request body.",
                                           underlying: error)
            }
        }
        let path = "/" + allSegments.joined(separator: "/")
        let retryable = Self.isRetryable(method: method, path: path)
        var request = try buildRequest(method: method, segments: allSegments, query: query,
                                       body: encodedBody, accept: accept,
                                       sendsCredential: scope.sendsCredential)
        // A fresh nonce per request; the reply must echo it. Retries after a
        // 429 reuse it, which is sound: the 429 reply is never verified or
        // accepted, so no signed reply for this nonce exists before the one
        // that is.
        let signing = signResponse ? responseSigning : nil
        let signedRequest = signing.map { _ in
            SignedRequestInfo(method: method, url: request.url, nonce: nonceGenerator())
        }
        if let signedRequest {
            request.setValue(ResponseSignatureVerifier.acceptHeader(nonce: signedRequest.nonce),
                             forHTTPHeaderField: "Tamga-Accept-Signature")
        }

        var attempt = 0
        while true {
            let (data, response) = try await perform(request)

            if response.statusCode != 429 || !retryable || attempt >= maxRetries {
                try throwIfError(data: data, response: response)
                if let signing, let signedRequest {
                    try ResponseSignatureVerifier.verify(
                        response: response, body: data, request: signedRequest, signing: signing)
                }
                return (data, response.statusCode)
            }

            let delay = Self.retryDelayMilliseconds(
                attempt: attempt,
                retryAfterSeconds: Self.parseRetryAfterSeconds(
                    response.value(forHTTPHeaderField: "Retry-After")),
                jitterMilliseconds: jitterMilliseconds()
            )
            do {
                try await Task.sleep(nanoseconds: delay * 1_000_000)
            } catch {
                throw TamgaError.transport(
                    message: "Cancelled while backing off from a rate limit.", underlying: error)
            }
            attempt += 1
        }
    }

    private func perform(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            let (data, response) = try await performer.perform(request)
            guard data.count <= maxResponseBytes else {
                throw TamgaError.transport(
                    message: "Server response body exceeded this client's "
                        + "\(maxResponseBytes) byte limit.", underlying: nil)
            }
            return (data, response)
        } catch let error as TamgaError {
            throw error
        } catch {
            throw TamgaError.transport(
                message: "Request failed.", underlying: Self.withoutRequestURL(error))
        }
    }

    /// Builds the outgoing request.
    ///
    /// `sendsCredential` defaults to `true` so that forgetting it fails in the
    /// direction every other route already goes -- an omitted argument sends the
    /// credential, it does not silently drop one.
    private func buildRequest(method: String, segments: [String], query: [URLQueryItem],
                              body: Data?, accept: String,
                              sendsCredential: Bool = true) throws -> URLRequest {
        // The host is validated here rather than in `TamgaClient.init`, so an
        // unusable host surfaces as a real error instead of forcing the
        // initializer to either trap or become throwing.
        guard let baseURL = URL(string: host) else {
            throw TamgaError.transport(message: "Host is not a valid URL: \(host)",
                                       underlying: nil)
        }
        guard var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false) else {
            throw TamgaError.transport(message: "Could not build a request URL.", underlying: nil)
        }

        // Every segment is percent-encoded individually and the path is
        // assembled from the encoded forms. `URL.appendPathComponent` is NOT
        // safe here: it leaves both `/` and dot-segments intact, so an id of
        // `../../evil` produced `.../licenses/../../evil/actions/check-in` and
        // called an entirely different endpoint.
        let encoded = try segments.map(Self.encodePathSegment)
        let basePath = components.percentEncodedPath.hasSuffix("/")
            ? String(components.percentEncodedPath.dropLast())
            : components.percentEncodedPath
        components.percentEncodedPath = basePath + "/" + encoded.joined(separator: "/")

        var items = query
        if sendsCredential, let authItem = auth.queryItem {
            items.append(authItem)
        }
        if !items.isEmpty {
            components.queryItems = items
        }
        guard let url = components.url else {
            throw TamgaError.transport(message: "Could not build a request URL.", underlying: nil)
        }

        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpBody = body
        request.setValue(accept, forHTTPHeaderField: "Accept")
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue(Self.sanitizeVersion(apiVersion), forHTTPHeaderField: "Tamga-Version")
        if let otp, !otp.isEmpty {
            request.setValue(otp, forHTTPHeaderField: "Tamga-OTP")
        }
        // Content-Type only when there is a body, so a bodyless POST does not
        // advertise a payload it is not sending.
        if body != nil {
            request.setValue("application/vnd.api+json", forHTTPHeaderField: "Content-Type")
        }
        if sendsCredential, let header = auth.header {
            request.setValue(header.value, forHTTPHeaderField: header.name)
        }
        // Rides with the credential, and only with the credential: an
        // anonymous route sends neither. See `originHeader`.
        if sendsCredential, let origin = originHeader {
            request.setValue(origin, forHTTPHeaderField: "Origin")
        }
        return request
    }

    /// Converts a non-2xx response into a `TamgaError.api`.
    ///
    /// The body is untrusted input from the network. An unreadable body, a
    /// non-JSON:API body, and an empty `errors` array all degrade to a
    /// synthetic `UNKNOWN` code rather than throwing a decode failure that
    /// would mask the real HTTP status.
    private func throwIfError(data: Data, response: HTTPURLResponse) throws {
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
