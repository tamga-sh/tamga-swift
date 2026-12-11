import Crypto
import Foundation
import Tamga

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// The body of a validation reply (`validateByKey`, `validateById`), for **tests
/// only**: `{"data": <licence>, "meta": {ts, valid, detail, code}}`.
///
/// Sign it with `TestSigningKey.signedValidationResponse(body:for:)`. The
/// defaults are a valid licence for the same product and policy as
/// `TestLicensePayload`'s.
public struct TestValidationPayload: Sendable, Equatable {
    public var licenseId: String
    public var productId: String
    public var policyId: String
    public var status: String
    public var valid: Bool
    public var code: String
    public var detail: String
    /// `meta.ts`. The verifier requires the signature's `created` to be within
    /// 60 seconds of it, and `created` defaults to the current time.
    public var timestamp: Date

    public init(
        licenseId: String = "01936f3e-0000-7000-8000-00000000b001",
        productId: String = "01936f3e-0000-7000-8000-00000000d001",
        policyId: String = "01936f3e-0000-7000-8000-00000000c001",
        status: String = "ACTIVE",
        valid: Bool = true,
        code: String = "VALID",
        detail: String = "is valid",
        timestamp: Date = Date()
    ) {
        self.licenseId = licenseId
        self.productId = productId
        self.policyId = policyId
        self.status = status
        self.valid = valid
        self.code = code
        self.detail = detail
        self.timestamp = timestamp
    }

    public func json() throws -> Data {
        try TestJSON.encode(ValidationBodyWire(
            data: ValidationResourceWire(
                type: "licenses", id: licenseId,
                attributes: ValidationAttributesWire(policyId: policyId, productId: productId, status: status)),
            meta: ValidationMetaWire(
                ts: TestJSON.rfc3339Millis(timestamp), valid: valid, detail: detail, code: code)))
    }
}

private struct ValidationBodyWire: Encodable {
    let data: ValidationResourceWire
    let meta: ValidationMetaWire
}

private struct ValidationResourceWire: Encodable {
    let type: String
    let id: String
    let attributes: ValidationAttributesWire
}

private struct ValidationAttributesWire: Encodable {
    let policyId: String
    let productId: String
    let status: String

    private enum CodingKeys: String, CodingKey {
        case policyId = "policy_id", productId = "product_id", status
    }
}

private struct ValidationMetaWire: Encodable {
    let ts: String
    let valid: Bool
    let detail: String
    let code: String
}

extension TestSigningKey {
    /// Builds a signed validation reply, the `{"meta":{"signed":{…}}}` envelope
    /// the server returns when a request carries `Tamga-Accept-Signature`, for
    /// **tests only**.
    ///
    /// The signature binds `body` to the request it answers (method, path,
    /// request body and nonce), exactly as the verifier rebuilds it. A test
    /// double for `HTTPRequestPerforming` is the usual caller: it sees the
    /// request, so `signedValidationResponse(body:for:)` is the easier form.
    ///
    /// - Parameters:
    ///   - body: the reply body to carry, usually `TestValidationPayload.json()`.
    ///   - nonce: the request's nonce, 16 to 64 of `[A-Za-z0-9_-]`.
    ///   - method: the request's HTTP method.
    ///   - path: the request path as the SDK sent it, from `/v1/` on (no query).
    ///   - requestBody: the exact request body bytes, or `nil` when it had none.
    ///   - status: the reply's HTTP status; the verifier signs and checks it.
    ///   - created: the signature's `created`, Unix seconds. Defaults to now.
    /// - Returns: the envelope JSON, to use as the reply body.
    public func signedValidationResponse(
        body: Data,
        nonce: String,
        method: String = "POST",
        path: String,
        requestBody: Data? = nil,
        status: Int = 200,
        created: Int64? = nil
    ) throws -> String {
        guard Self.isValidNonce(nonce) else {
            throw TestSignerError.invalidArgument("the nonce must match [A-Za-z0-9_-]{16,64}")
        }
        let sentBody = (requestBody?.isEmpty ?? true) ? nil : requestBody
        let digest = Self.contentDigest(body)
        let bound = sentBody == nil ? "" : " \"content-digest\";req"
        let params = "(\"@status\" \"content-digest\" \"@method\";req \"@path\";req\(bound));"
            + "created=\(created ?? TestJSON.now());keyid=\"\(kid)\";alg=\"ml-dsa-87\";nonce=\"\(nonce)\""

        var lines = [
            "\"@status\": \(status)",
            "\"content-digest\": \(digest)",
            "\"@method\";req: \(method.uppercased())",
            "\"@path\";req: \(path)"
        ]
        if let sentBody { lines.append("\"content-digest\";req: \(Self.contentDigest(sentBody))") }
        lines.append("\"@signature-params\": \(params)")
        let signature = try sign(Data(lines.joined(separator: "\n").utf8), context: .validationResponse)

        return try TestJSON.string(TestJSON.encode(EnvelopeWire(meta: EnvelopeMetaWire(signed: EnvelopeSignedWire(
            body: body.base64EncodedString(),
            contentDigest: digest,
            signatureInput: "sig1=\(params)",
            signature: "sig1=:\(signature.base64EncodedString()):")))))
    }

    /// As `signedValidationResponse(body:nonce:method:path:requestBody:status:created:)`,
    /// reading the nonce, method, path and body from the `URLRequest` the SDK
    /// sent (its `Tamga-Accept-Signature` header carries the nonce).
    ///
    /// - Throws: `TestSignerError.invalidArgument` when the request did not ask
    ///   for a signature, i.e. the client under test has no `ResponseSigning`.
    public func signedValidationResponse(
        body: Data, for request: URLRequest, status: Int = 200, created: Int64? = nil
    ) throws -> String {
        guard let accept = request.value(forHTTPHeaderField: "Tamga-Accept-Signature"),
              let nonce = Self.nonce(inAcceptHeader: accept) else {
            throw TestSignerError.invalidArgument(
                "the request has no Tamga-Accept-Signature nonce; configure ResponseSigning on the client")
        }
        let full = request.url.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false) }?
            .percentEncodedPath ?? ""
        let path = full.range(of: "/v1/").map { String(full[$0.lowerBound...]) } ?? full
        return try signedValidationResponse(
            body: body, nonce: nonce, method: request.httpMethod ?? "GET", path: path,
            requestBody: request.httpBody, status: status, created: created)
    }

    private static func contentDigest(_ bytes: Data) -> String {
        "sha-512=:" + Data(SHA512.hash(data: bytes)).base64EncodedString() + ":"
    }

    private static func isValidNonce(_ nonce: String) -> Bool {
        (16...64).contains(nonce.utf8.count) && nonce.utf8.allSatisfy {
            ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A)
                || $0 == 0x2D || $0 == 0x5F
        }
    }

    /// `algorithm="ml-dsa-87"; nonce="…"` -> the nonce.
    private static func nonce(inAcceptHeader header: String) -> String? {
        guard let start = header.range(of: "nonce=\"") else { return nil }
        let rest = header[start.upperBound...]
        guard let end = rest.firstIndex(of: "\"") else { return nil }
        return String(rest[..<end])
    }
}

private struct EnvelopeWire: Encodable {
    let meta: EnvelopeMetaWire
}

private struct EnvelopeMetaWire: Encodable {
    let signed: EnvelopeSignedWire
}

private struct EnvelopeSignedWire: Encodable {
    let body: String
    let contentDigest: String
    let signatureInput: String
    let signature: String

    private enum CodingKeys: String, CodingKey {
        case body, contentDigest = "content_digest", signatureInput = "signature_input", signature
    }
}
