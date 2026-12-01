import Foundation
import Testing

@testable import Tamga

/// Covers the two controls that live in the `URLSession` layer and therefore
/// cannot be reached through `MockPerformer`. Both are security boundaries.
@Suite("URLSessionTransport")
struct URLSessionTransportTests {
    @Test("a redirect is refused rather than followed")
    func redirectIsRefused() async throws {
        // OkHttp strips Authorization across origins but nothing strips a
        // manually-set Cookie, and URLSession follows redirects by default.
        // Refusing outright is what keeps a 3xx from carrying credentials to a
        // host the caller never configured.
        guard let server = LoopbackServer(
            behaviour: .redirect(status: 302, reason: "Found", to: "http://127.0.0.1:1/stolen"))
        else {
            Issue.record("could not start the loopback server")
            return
        }
        defer { server.stop() }

        let client = TamgaClient(accountId: "acct-123", auth: .sessionCookie("sess-secret"),
                                 host: server.baseURL, timeout: 10)

        do {
            _ = try await client.checkIn("lic-1")
            Issue.record("expected the 302 to surface rather than be followed")
        } catch let error as TamgaError {
            // The redirect surfaces as an ordinary API error carrying the 302,
            // which is only possible if it was not followed.
            #expect(error.httpStatus == 302)
        }
    }

    /// The artifact download route answers `303 See Other`, not `302`, and the
    /// two are not interchangeable to `URLSession` -- a `303` rewrites the
    /// follow-up to `GET`, which is precisely the shape that would sail through
    /// unnoticed. The redirect target here is a second real server, so "was not
    /// followed" is asserted as "was never contacted" rather than inferred from
    /// the status that came back.
    ///
    /// **The credential is `.sessionCookie` on purpose, and that is the whole
    /// point of this test.** Measured against these same loopback servers with
    /// the refusal disabled: `URLSession` rebuilds a redirect's follow-up
    /// request *without* the original `Authorization` header, cross-origin and
    /// same-origin alike, so `.licenseKey`, `.bearer` and the `basic*` forms
    /// never reach the target and `.queryParameter` is displaced by the target's
    /// own query string. `.sessionCookie` is a manually-set `Cookie` header
    /// with `httpShouldSetCookies` false, nothing strips it, and it arrived at
    /// the other origin intact.
    ///
    /// So this refusal protects exactly one credential form. Testing it with a
    /// licence key would have passed for the wrong reason and left someone free
    /// to conclude the guard was redundant.
    @Test("a 303 to another host is refused, and the cookie credential never reaches it")
    func seeOtherIsRefusedAndTargetIsNeverContacted() async throws {
        guard let storage = LoopbackServer(behaviour: .body(declaredLength: 2, actualBytes: 2))
        else {
            Issue.record("could not start the storage loopback server")
            return
        }
        defer { storage.stop() }

        guard let api = LoopbackServer(behaviour: .redirect(
            status: 303, reason: "See Other",
            to: "\(storage.baseURL)/bucket/art-1?X-Amz-Signature=deadbeef"))
        else {
            Issue.record("could not start the api loopback server")
            return
        }
        defer { api.stop() }

        let client = TamgaClient(accountId: "acct-123", auth: .sessionCookie("sess-secret"),
                                 host: api.baseURL, timeout: 10)

        do {
            _ = try await client.downloadArtifact("art-1")
            Issue.record("expected the 303 to surface rather than be followed")
        } catch let error as TamgaError {
            #expect(error.httpStatus == 303)
        }

        #expect(api.acceptedConnections == 1)
        // The credential never left the configured host.
        #expect(storage.acceptedConnections == 0)
    }

    @Test("a response declaring more than the cap is refused before it transfers")
    func oversizedDeclaredResponseIsRefused() async throws {
        guard let server = LoopbackServer(
            behaviour: .body(declaredLength: 5_000_000, actualBytes: 1_024))
        else {
            Issue.record("could not start the loopback server")
            return
        }
        defer { server.stop() }

        let client = TamgaClient(accountId: "acct-123", auth: .licenseKey("k"),
                                 host: server.baseURL, timeout: 10,
                                 maxResponseBytes: 4_096)

        do {
            _ = try await client.checkIn("lic-1")
            Issue.record("expected the oversized response to be refused")
        } catch let error as TamgaError {
            guard case .transport(let message, _) = error else {
                Issue.record("expected .transport, got \(error)")
                return
            }
            #expect(message.contains("byte limit"))
        }
    }

    @Test("a response within the cap is delivered normally")
    func responseWithinTheCapIsDelivered() async throws {
        let body = "{\"data\":{\"id\":\"lic-1\",\"type\":\"licenses\",\"attributes\":{}}}"
        guard let server = LoopbackServer(
            behaviour: .body(declaredLength: body.utf8.count, actualBytes: 0))
        else {
            Issue.record("could not start the loopback server")
            return
        }
        defer { server.stop() }

        // The server writes only the header for this case, so the request times
        // out rather than completing -- what matters is that the cap did not
        // reject it up front, which a `byte limit` message would prove.
        let client = TamgaClient(accountId: "acct-123", auth: .licenseKey("k"),
                                 host: server.baseURL, timeout: 2,
                                 maxResponseBytes: Transport.maxResponseBytes)

        do {
            _ = try await client.checkIn("lic-1")
        } catch let error as TamgaError {
            if case .transport(let message, _) = error {
                #expect(!message.contains("byte limit"))
            }
        }
    }
}

/// Signed replies carry no content-coding, so the digest is over exactly the bytes
/// received. These run against a real socket because only the real `URLSession`
/// decides whether a body is decompressed before the SDK hashes it.
@Suite("Content-coding on signed replies")
struct ContentCodingTests {
    private func response(headers: [String: String], body: Data) -> Data {
        var head = "HTTP/1.1 200 OK\r\n"
        for (name, value) in headers { head += "\(name): \(value)\r\n" }
        head += "Content-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        return Data(head.utf8) + body
    }

    @Test("a signed request asks for the identity coding on the wire")
    func signedRequestSendsAcceptEncodingIdentity() async throws {
        let server = try #require(LoopbackServer(behaviour: .rawResponse(
            response(headers: ["Content-Type": "application/json"], body: Data("{}".utf8)))))
        defer { server.stop() }
        let client = TamgaClient(
            accountId: "acct", auth: .licenseKey("k"), host: server.baseURL, timeout: 5,
            responseSigning: ResponseSigning(keySet: [], require: false))

        _ = try? await client.quickValidate("lic-1")

        let request = server.receivedRequest.lowercased()
        #expect(request.contains("accept-encoding: identity"), "\(request)")
        #expect(!request.contains("gzip"), "no compressed coding may be offered: \(request)")
    }

    /// gzip of the `valid_quick_validate_no_body_flat_reply` vector's body, so the
    /// vector's own signature headers are valid for the decompressed bytes.
    private static let gzipVectorBody = Data(hex:
        "1f8b0800000000000213ab562a2956b25232323032d53534d43536083130b002233d03038328251d"
        + "a5b2c49ccc1425ab92a2d2541da594d492c4cc1ca086cc620588848e52727e4a2a5024ccd1c7d345"
        + "a9160096d90b5051000000")

    /// Runs the vector's quick-validate reply through the real `URLSession` path,
    /// optionally content-coded, and returns the outcome.
    private func quickValidate(coded: Bool) async throws -> Result<ValidationMeta, TamgaError> {
        let vectors = try VectorFixture.decode(ResponseSignatureVectors.self, "response-signature")
        let testCase = try #require(vectors.cases.first { $0.name == "valid_quick_validate_no_body_flat_reply" })
        var headers = testCase.response.headers.merging(["Content-Type": "application/json"]) { first, _ in first }
        let body: Data
        if coded {
            headers["Content-Encoding"] = "gzip"
            body = Self.gzipVectorBody
        } else {
            body = Data(testCase.response.body.utf8)
        }
        let server = try #require(LoopbackServer(behaviour: .rawResponse(response(headers: headers, body: body))))
        defer { server.stop() }
        let nonce = testCase.nonce
        let client = TamgaClient(
            accountId: testCase.accountId, auth: .licenseKey("k"), host: server.baseURL,
            performer: URLSessionTransport(configuration: .ephemeral, maxResponseBytes: 1_000_000),
            responseSigning: ResponseSigning(
                keySet: [.ed25519(publicKey: vectors.publicKeyB64)], require: true),
            nonceGenerator: { nonce })
        do {
            return .success(try await client.quickValidate("01936f3e-0000-7000-8000-00000000b001"))
        } catch let error as TamgaError {
            return .failure(error)
        }
    }

    @Test("control: the vector's identity-coded reply verifies over a real socket")
    func identityReplyVerifies() async throws {
        guard case .success(let meta) = try await quickValidate(coded: false) else {
            Issue.record("the uncoded vector reply must verify")
            return
        }
        #expect(meta.valid)
    }

    @Test("a content-coded reply is refused even though URLSession decodes it to bytes the signature covers")
    func contentCodedReplyIsRefused() async throws {
        guard case .failure(let error) = try await quickValidate(coded: true),
              case .responseSignatureInvalid(let reason) = error else {
            Issue.record("a gzip-coded signed reply must be RESPONSE_SIGNATURE_INVALID")
            return
        }
        #expect(reason.contains("content-coding"))
    }
}

private extension Data {
    init(hex: String) {
        var bytes: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16) ?? 0)
            index = next
        }
        self.init(bytes)
    }
}
