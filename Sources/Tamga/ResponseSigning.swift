import Crypto
import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Signed validation responses (RFC 9421 subset, Ed25519 only).
///
/// With this set on `TamgaClient`, every validation call (`validateByKey`,
/// `validateById`, `quickValidate`) sends `Tamga-Accept-Signature` with a fresh
/// nonce and verifies the reply, so a reply cannot be forged, edited, or
/// replayed from another request by whatever sits between the app and the
/// server. A reply that fails verification is thrown away: never returned, never
/// cached.
///
/// `keySet` must be keys compiled into your build. A key set fetched at
/// runtime from the server it is supposed to authenticate is not a trust anchor
/// (see `TamgaClient.listSigningKeys()`).
public struct ResponseSigning: Sendable {
    /// The Ed25519 keys a reply may be signed with. Retired keys stay in.
    public let keySet: [TamgaSigningKey]
    /// Fail with `TamgaError.responseSignatureMissing` when a validation reply
    /// carries no signature at all. Set this: with it off, anyone able to strip
    /// three headers turns the check off.
    public let require: Bool

    public init(keySet: [TamgaSigningKey], require: Bool = false) {
        self.keySet = keySet
        self.require = require
    }
}

/// What the verifier needs to know about the request a reply answers.
///
/// Everything here comes from the request this SDK built, never from the reply:
/// the method, the path actually requested, the nonce, and the exact body bytes
/// that went on the wire.
struct SignedRequestInfo: Sendable {
    let method: String
    /// The path actually requested, cut at the first `/v1/`.
    let path: String
    let nonce: String
    /// The request body exactly as sent, or `nil` when the request had none (or an
    /// empty one). It decides which of the two reply forms is acceptable.
    let body: Data?

    init(method: String, url: URL?, nonce: String, body: Data?) {
        self.method = method.uppercased()
        self.nonce = nonce
        self.body = (body?.isEmpty ?? true) ? nil : body
        let full = url.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false) }?
            .percentEncodedPath ?? ""
        // A deployment behind a proxy that prefixes a path still matches.
        if let range = full.range(of: "/v1/") {
            self.path = String(full[range.lowerBound...])
        } else {
            self.path = full
        }
    }
}

enum ResponseSignatureVerifier {
    /// `Tamga-Accept-Signature` value for a request.
    static func acceptHeader(nonce: String) -> String {
        "algorithm=\"ed25519\"; nonce=\"\(nonce)\""
    }

    /// 24 CSPRNG bytes as base64url without padding: 32 characters.
    static func randomNonce() -> String {
        var generator = SystemRandomNumberGenerator()
        let bytes = (0..<24).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        return Base64URL.encode(Data(bytes))
    }

    /// The two accepted `Signature-Input` forms. Exactly one is tried, chosen by
    /// whether this SDK sent a request body: the other form is a downgrade or a
    /// mismatch, not an alternative.
    private static let fourComponentPattern = try? NSRegularExpression(
        pattern: "^sig1=\\(\"@status\" \"content-digest\" \"@method\";req \"@path\";req\\);"
            + "created=(\\d{1,12});keyid=\"([0-9a-f]{16})\";alg=\"ed25519\";"
            + "nonce=\"([A-Za-z0-9_-]{16,64})\"\\z")
    private static let fiveComponentPattern = try? NSRegularExpression(
        pattern: "^sig1=\\(\"@status\" \"content-digest\" \"@method\";req \"@path\";req "
            + "\"content-digest\";req\\);"
            + "created=(\\d{1,12});keyid=\"([0-9a-f]{16})\";alg=\"ed25519\";"
            + "nonce=\"([A-Za-z0-9_-]{16,64})\"\\z")
    private static let signaturePattern = try? NSRegularExpression(
        pattern: "^sig1=:([A-Za-z0-9+/]+={0,2}):\\z")

    private static let allowedClockDistanceSeconds = 60.0

    /// Verifies a reply, in the contract's order. Any failure throws
    /// `responseSignatureInvalid`; the absence of every signature header throws
    /// `responseSignatureMissing` when `signing.require` is set and is otherwise
    /// a pass-through.
    static func verify(
        response: HTTPURLResponse, body: Data, request: SignedRequestInfo, signing: ResponseSigning
    ) throws {
        let input = response.value(forHTTPHeaderField: "Signature-Input")
        let signature = response.value(forHTTPHeaderField: "Signature")
        let digest = response.value(forHTTPHeaderField: "Content-Digest")
        guard input != nil || signature != nil || digest != nil else {
            if signing.require { throw TamgaError.responseSignatureMissing }
            return
        }
        guard let input, let signature, let digest else {
            throw invalid("a signature header is missing")
        }

        try rejectContentCoding(response)

        // 1. the form, chosen by what this SDK sent
        guard let parts = parse(signatureInput: input, hasRequestBody: request.body != nil) else {
            throw invalid("Signature-Input is not the canonical form for this request (form)")
        }
        // 2. the nonce
        guard parts.nonce == request.nonce else { throw invalid("nonce does not match the request (nonce)") }

        // 3. the response digest
        let expectedDigest = digestValue(of: body)
        guard ConstantTime.equals(digest, expectedDigest) else {
            throw invalid("Content-Digest mismatch (content_digest)")
        }

        // 4. the base, from this SDK's own request data -- never from the reply
        var lines = [
            "\"@status\": \(response.statusCode)",
            "\"content-digest\": \(digest)",
            "\"@method\";req: \(request.method)",
            "\"@path\";req: \(request.path)"
        ]
        if let sent = request.body {
            lines.append("\"content-digest\";req: \(digestValue(of: sent))")
        }
        lines.append("\"@signature-params\": \(input.dropFirst("sig1=".count))")

        // 5. the signature
        guard let signatureBytes = decode(signature: signature) else {
            throw invalid("Signature is not a 64-byte Ed25519 signature (signature)")
        }
        guard verified(Data(lines.joined(separator: "\n").utf8), signature: signatureBytes,
                       keyId: parts.keyId, keys: signing.keySet) else {
            throw invalid("signature does not verify (signature)")
        }

        // 6. the skew: `meta.ts`, or the top-level `ts` of the flat quick-validate reply
        guard let timestamp = responseTimestamp(body, flat: request.body == nil),
              abs(Double(parts.created) - timestamp) <= allowedClockDistanceSeconds else {
            throw invalid("created is not within 60 s of the signed ts (skew)")
        }
    }

    /// A signed reply carries no content-coding, so its digest is over exactly the
    /// bytes on the wire. URLSession decodes a coded body before this code sees it
    /// (and keeps the `Content-Encoding` header), so a coded reply would be hashed
    /// in a form the server never signed: refuse it outright.
    private static func rejectContentCoding(_ response: HTTPURLResponse) throws {
        guard let coding = response.value(forHTTPHeaderField: "Content-Encoding")?
            .trimmingCharacters(in: .whitespaces).lowercased(), !coding.isEmpty, coding != "identity"
        else { return }
        throw invalid("the reply is content-coded (\(coding)); signed replies carry no content-coding (form)")
    }

    /// `sha-256=:<std-base64(SHA-256(bytes))>:`
    private static func digestValue(of bytes: Data) -> String {
        "sha-256=:" + Data(SHA256.hash(data: bytes)).base64EncodedString() + ":"
    }

    private static func invalid(_ reason: String) -> TamgaError {
        .responseSignatureInvalid(reason: reason)
    }

    private struct InputParts {
        let created: Int64
        let keyId: String
        let nonce: String
    }

    private static func parse(signatureInput: String, hasRequestBody: Bool) -> InputParts? {
        guard let pattern = hasRequestBody ? fiveComponentPattern : fourComponentPattern,
              let match = pattern.firstMatch(
                  in: signatureInput, range: NSRange(signatureInput.startIndex..., in: signatureInput)),
              let created = capture(1, of: match, in: signatureInput).flatMap({ Int64($0) }),
              let keyId = capture(2, of: match, in: signatureInput),
              let nonce = capture(3, of: match, in: signatureInput) else { return nil }
        return InputParts(created: created, keyId: keyId, nonce: nonce)
    }

    private static func decode(signature header: String) -> Data? {
        guard let pattern = signaturePattern,
              let match = pattern.firstMatch(in: header, range: NSRange(header.startIndex..., in: header)),
              let encoded = capture(1, of: match, in: header),
              let bytes = Data(base64Encoded: encoded), bytes.count == 64 else { return nil }
        return bytes
    }

    private static func capture(_ index: Int, of match: NSTextCheckingResult, in text: String) -> String? {
        Range(match.range(at: index), in: text).map { String(text[$0]) }
    }

    /// Tries the key the reply names first, then every other Ed25519 key.
    private static func verified(
        _ message: Data, signature: Data, keyId: String, keys: [TamgaSigningKey]
    ) -> Bool {
        let ed25519 = keys.filter { $0.algorithm == TamgaSigningKey.ed25519Algorithm }
        let named = ed25519.filter { $0.kid == keyId || $0.computedKeyId == keyId }
        let others = ed25519.filter { key in !named.contains(where: { $0 == key }) }
        return (named + others).contains { key in
            key.publicKeyBytes.map {
                Ed25519.verify(publicKey: $0, message: message, signature: signature)
            } ?? false
        }
    }

    /// `meta.ts` of an enveloped reply (validate-key, validate), or the top-level
    /// `ts` of the flat quick-validate reply.
    private static func responseTimestamp(_ body: Data, flat: Bool) -> Double? {
        guard let root = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] else { return nil }
        let source = flat ? root : root["meta"] as? [String: Any]
        guard let text = source?["ts"] as? String else { return nil }
        return TamgaDates.parse(text)?.timeIntervalSince1970
    }
}
