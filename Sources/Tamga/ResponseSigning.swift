import Crypto
import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Signed validation responses (RFC 9421 subset, ML-DSA-87 only).
///
/// With this set on `TamgaClient`, every validation call (`validateByKey`,
/// `validateById`, `quickValidate`) sends
/// `Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="…"` with a fresh nonce
/// and verifies the reply, so a reply cannot be forged, edited, or replayed from
/// another request by whatever sits between the app and the server.
///
/// A signed `2xx` reply's body is the envelope
/// `{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}`;
/// the signature travels in the body, not in headers, because a 4627-byte
/// ML-DSA-87 signature overflows a reverse proxy's default header buffer. The
/// SDK verifies it with the context string `tamga/validation-response/v1` and
/// hands the decoded inner `body` to the rest of the client. A reply that fails
/// verification is thrown away: never returned, never cached, and never
/// downgraded to "use the unverified body".
///
/// `keySet` must be keys compiled into your build. A key set fetched at
/// runtime from the server it is supposed to authenticate is not a trust anchor
/// (see `TamgaClient.listSigningKeys()`).
public struct ResponseSigning: Sendable {
    /// The ML-DSA-87 keys a reply may be signed with. Retired keys stay in; a
    /// revoked key must be removed. A reply is verified only with the key whose
    /// `kid` equals its `keyid`, never by trying the others.
    public let keySet: [TamgaSigningKey]
    /// Fail with `TamgaError.responseSignatureMissing` when a `2xx` validation
    /// reply is not the signed envelope. Set this once the server is upgraded:
    /// with it off, anyone able to rewrite the body to an unsigned one turns the
    /// check off.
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
        "algorithm=\"ml-dsa-87\"; nonce=\"\(nonce)\""
    }

    /// 24 CSPRNG bytes as base64url without padding: 32 characters.
    static func randomNonce() -> String {
        var generator = SystemRandomNumberGenerator()
        let bytes = (0..<24).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        return Base64URL.encode(Data(bytes))
    }

    /// The two accepted `signature_input` forms. Exactly one is tried, chosen by
    /// whether this SDK sent a request body: the other form is a downgrade or a
    /// mismatch, not an alternative. `[0-9]`, not `\d`, and anchored at both ends
    /// (`\z`, not `$`, which would accept a trailing newline).
    private static let fourComponentPattern = try? NSRegularExpression(
        pattern: "^sig1=\\(\"@status\" \"content-digest\" \"@method\";req \"@path\";req\\);"
            + "created=([0-9]{1,12});keyid=\"([0-9a-f]{16})\";alg=\"ml-dsa-87\";"
            + "nonce=\"([A-Za-z0-9_-]{16,64})\"\\z")
    private static let fiveComponentPattern = try? NSRegularExpression(
        pattern: "^sig1=\\(\"@status\" \"content-digest\" \"@method\";req \"@path\";req "
            + "\"content-digest\";req\\);"
            + "created=([0-9]{1,12});keyid=\"([0-9a-f]{16})\";alg=\"ml-dsa-87\";"
            + "nonce=\"([A-Za-z0-9_-]{16,64})\"\\z")
    private static let signaturePattern = try? NSRegularExpression(
        pattern: "^sig1=:([A-Za-z0-9+/]+={0,2}):\\z")

    private static let allowedClockDistanceSeconds = 60.0

    /// Verifies a reply in the contract's order and returns the body the caller
    /// must decode: the envelope's inner `body` for a verified signed reply, the
    /// reply as received otherwise.
    ///
    /// Only a `2xx` reply is ever signed, so anything else passes through
    /// untouched for the error path. A `2xx` reply that is not the envelope
    /// throws `responseSignatureMissing` when `signing.require` is set and passes
    /// through otherwise. An envelope that fails any step throws
    /// `responseSignatureInvalid`, whose reason names the step in parentheses.
    static func verify(
        statusCode: Int, body: Data, request: SignedRequestInfo, signing: ResponseSigning
    ) throws -> Data {
        guard (200..<300).contains(statusCode),
              let envelope = try signedEnvelope(body, require: signing.require) else { return body }
        guard let inner = Data(base64Encoded: envelope.body) else {
            throw invalid("meta.signed.body is not standard base64 (envelope)")
        }

        // 1. the form, chosen by what this SDK sent
        let input = envelope.signatureInput
        guard let parts = parse(signatureInput: input, hasRequestBody: request.body != nil) else {
            throw invalid("signature_input is not the canonical form for this request (form)")
        }
        // 2. the nonce
        guard parts.nonce == request.nonce else { throw invalid("nonce does not match the request (nonce)") }

        // 3. the response digest, over the decoded inner body
        guard ConstantTime.equals(envelope.contentDigest, digestValue(of: inner)) else {
            throw invalid("content_digest mismatch (content_digest)")
        }

        // 4 and 5. the base, from this SDK's own request data -- never from the
        // reply -- and the signature, with the key `keyid` names and no other
        guard let signatureBytes = decode(signature: envelope.signature) else {
            throw invalid("signature is not a 4627-byte ML-DSA-87 signature (signature)")
        }
        let message = signatureBase(statusCode: statusCode, envelope: envelope, request: request)
        guard verified(message, signature: signatureBytes, keyId: parts.keyId, keys: signing.keySet) else {
            throw invalid("signature does not verify under key \(parts.keyId) (signature)")
        }

        // 6. the skew: `meta.ts`, or the top-level `ts` of the flat quick-validate reply,
        // read from a body that only one reading of exists
        if let reason = StrictJSON.failure(inner) {
            throw invalid("the signed body is not strict JSON: \(reason) (skew)")
        }
        guard let timestamp = responseTimestamp(inner, flat: request.body == nil),
              abs(Double(parts.created) - timestamp) <= allowedClockDistanceSeconds else {
            throw invalid("created is not within 60 s of the signed ts (skew)")
        }
        return inner
    }

    /// The envelope of a signed reply, or `nil` for an unsigned one that may
    /// pass through. A malformed envelope never passes, `require` or not.
    private static func signedEnvelope(_ body: Data, require: Bool) throws -> SignedEnvelope? {
        switch SignedEnvelope.classify(body) {
        case .unsigned:
            if require { throw TamgaError.responseSignatureMissing }
            return nil
        case .malformed(let reason):
            throw invalid("the reply is not exactly the signed envelope: \(reason) (envelope)")
        case .signed(let envelope):
            return envelope
        }
    }

    private static func signatureBase(
        statusCode: Int, envelope: SignedEnvelope, request: SignedRequestInfo
    ) -> Data {
        var lines = [
            "\"@status\": \(statusCode)",
            "\"content-digest\": \(envelope.contentDigest)",
            "\"@method\";req: \(request.method)",
            "\"@path\";req: \(request.path)"
        ]
        if let sent = request.body {
            lines.append("\"content-digest\";req: \(digestValue(of: sent))")
        }
        lines.append("\"@signature-params\": \(envelope.signatureInput.dropFirst("sig1=".count))")
        return Data(lines.joined(separator: "\n").utf8)
    }

    /// `sha-512=:<std-base64(SHA-512(bytes))>:`
    private static func digestValue(of bytes: Data) -> String {
        "sha-512=:" + Data(SHA512.hash(data: bytes)).base64EncodedString() + ":"
    }

    private static func invalid(_ reason: String) -> TamgaError {
        .responseSignatureInvalid(reason: reason)
    }

    private struct InputParts {
        let created: Int64
        let keyId: String
        let nonce: String
    }

    /// The form check alone, without the `Int64` parse that follows it, so a
    /// test can pin the pattern itself (ASCII digits, bounds, lower-case hex).
    static func canonicalFormMatch(_ signatureInput: String, hasRequestBody: Bool) -> NSTextCheckingResult? {
        guard let pattern = hasRequestBody ? fiveComponentPattern : fourComponentPattern else { return nil }
        return pattern.firstMatch(
            in: signatureInput, range: NSRange(signatureInput.startIndex..., in: signatureInput))
    }

    private static func parse(signatureInput: String, hasRequestBody: Bool) -> InputParts? {
        guard let match = canonicalFormMatch(signatureInput, hasRequestBody: hasRequestBody),
              let created = capture(1, of: match, in: signatureInput).flatMap({ Int64($0) }),
              let keyId = capture(2, of: match, in: signatureInput),
              let nonce = capture(3, of: match, in: signatureInput) else { return nil }
        return InputParts(created: created, keyId: keyId, nonce: nonce)
    }

    private static func decode(signature value: String) -> Data? {
        guard let pattern = signaturePattern,
              let match = pattern.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)),
              let encoded = capture(1, of: match, in: value),
              let bytes = Data(base64Encoded: encoded), bytes.count == MlDsa87.signatureLength else { return nil }
        return bytes
    }

    private static func capture(_ index: Int, of match: NSTextCheckingResult, in text: String) -> String? {
        Range(match.range(at: index), in: text).map { String(text[$0]) }
    }

    /// Only the key whose SPKI hashes to the reply's `keyid`, and only a live
    /// one (`isLive`: status exactly `active`, no `retired` date): a reply is
    /// live, so the server signs it with its active key. Trying every key, or a retired one, would let a reply signed with a
    /// retired or leaked key that is still in the set pass, and since the skew
    /// check does not consult the local clock it would pass forever. Files and
    /// proofs, which outlive a rotation, still verify under retired keys.
    private static func verified(
        _ message: Data, signature: Data, keyId: String, keys: [TamgaSigningKey]
    ) -> Bool {
        keys.filter { $0.isUsableMlDsa87 && $0.isLive && $0.computedKeyId == keyId }
            .contains { key in
                key.publicKeyBytes.map {
                    MlDsa87.verify(publicKeySPKI: $0, message: message, signature: signature,
                                   context: .validationResponse)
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
