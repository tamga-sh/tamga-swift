import Foundation
import Tamga
import TamgaTesting

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Shared by the suites: this target uses the public API only, as an
/// integrator's test target would, so it has its own small helpers.
enum Fixtures {
    static let licenseKey = "TEST-LICENSE-KEY"
    static let fingerprint = "test-fingerprint-0001"
    static let productId = TestLicensePayload().productId ?? ""

    /// The clock the verifiers are given, so no test depends on the wall clock.
    static func now(_ claims: TestFileClaims = TestFileClaims()) -> Int64 { claims.issuedAt + 10 }
}

/// An `HTTPRequestPerforming` whose reply is computed from the request, which is
/// how a test double gets the nonce a signed reply must echo.
struct RespondingPerformer: HTTPRequestPerforming {
    struct Failure: Error {}

    let reply: @Sendable (URLRequest) throws -> String

    func perform(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let body = try reply(request)
        guard let url = request.url,
              let response = HTTPURLResponse(
                url: url, statusCode: 200, httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json"])
        else { throw Failure() }
        return (Data(body.utf8), response)
    }
}

/// Takes a PEM certificate apart and puts it back together, so a test can alter
/// one field of a file the builder produced and keep the rest.
struct Certificate: Codable {
    var enc: String
    var sig: String
    var alg: String

    init(pem: String) throws {
        let lines = pem.split(separator: "\n")
        guard lines.count == 3, let json = Data(base64Encoded: String(lines[1])) else {
            throw RespondingPerformer.Failure()
        }
        self = try JSONDecoder().decode(Certificate.self, from: json)
    }

    func pem(label: String) throws -> String {
        let json = try JSONEncoder().encode(self)
        return "-----BEGIN \(label)-----\n\(json.base64EncodedString())\n-----END \(label)-----"
    }
}
