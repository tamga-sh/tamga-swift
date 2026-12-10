import Foundation
import Testing

@testable import Tamga

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// The value of the deprecated `NSURLErrorFailingURLStringErrorKey`, which
/// URLSession still sets.
private let failingURLStringKey = "NSErrorFailingURLStringKey"

/// A transport that fails the way URLSession does: with an error whose
/// `userInfo` names the failing URL, query string included.
private struct FailingPerformer: HTTPRequestPerforming {
    func perform(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        var info: [String: Any] = [NSLocalizedDescriptionKey: "could not connect"]
        if let url = request.url {
            info[NSURLErrorFailingURLErrorKey] = url
            info[failingURLStringKey] = url.absoluteString
            let inner = NSError(
                domain: NSPOSIXErrorDomain, code: 61,
                userInfo: [NSURLErrorFailingURLErrorKey: url])
            info[NSUnderlyingErrorKey] = inner
        }
        throw NSError(domain: NSURLErrorDomain, code: NSURLErrorCannotConnectToHost, userInfo: info)
    }
}

@Suite("Secrets never print")
struct SecretRedactionTests {
    private static let secret = "SUPER-SECRET-LICENSE-KEY-XYZ"

    private func renderings(_ value: Any) -> [String] {
        var dumped = ""
        dump(value, to: &dumped)
        var printed = ""
        print(value, terminator: "", to: &printed)
        var debugPrinted = ""
        debugPrint(value, terminator: "", to: &debugPrinted)
        return ["\(value)", String(describing: value), String(reflecting: value),
                dumped, printed, debugPrinted]
    }

    @Test("License never renders its key, and still renders something useful")
    func licenseRedactsItsKey() {
        let license = License(id: "lic-1", key: Self.secret, suspended: false, expiry: nil,
                              lastValidatedAt: nil, lastCheckInAt: nil, metadata: nil,
                              status: "ACTIVE", productId: "prod-1")
        for rendering in renderings(license) {
            #expect(!rendering.contains(Self.secret))
        }
        #expect("\(license)".contains("lic-1"))
        #expect("\(license)".contains("***"))
        #expect(license.key == Self.secret, "redaction must not change the stored value")
    }

    @Test("ValidationResult never renders the licence key")
    func validationResultRedactsTheKey() {
        let license = License(id: "lic-1", key: Self.secret, suspended: false, expiry: nil,
                              lastValidatedAt: nil, lastCheckInAt: nil, metadata: nil)
        let result = ValidationResult(
            license: license,
            meta: ValidationMeta(ts: nil, valid: true, detail: nil, code: .valid))
        for rendering in renderings(result) {
            #expect(!rendering.contains(Self.secret))
        }
    }

    @Test("a licence decoded from a response is redacted too")
    func decodedLicenseIsRedacted() throws {
        let body = """
        {"data":{"id":"lic-1","type":"licenses","attributes":{"key":"\(Self.secret)"}},\
        "meta":{"valid":true,"code":"VALID"}}
        """
        let result = try TamgaClient.decodeValidation(Data(body.utf8))
        for rendering in renderings(result) + renderings(result.license) {
            #expect(!rendering.contains(Self.secret))
        }
    }

    @Test("a transport error under query-parameter auth carries no query string")
    func transportErrorsDropTheQuery() async {
        let client = TamgaClient(
            accountId: "acct-1", auth: .queryParameter(Self.secret),
            host: "https://api.example.test", performer: FailingPerformer())

        do {
            _ = try await client.getHealthOrValidate()
            Issue.record("must throw")
        } catch {
            for rendering in renderings(error) + [error.localizedDescription] {
                #expect(!rendering.contains(Self.secret), "leaked: \(rendering.prefix(200))")
            }
            guard case TamgaError.transport(_, let underlying?) = error else {
                Issue.record("expected a transport error that keeps its underlying cause")
                return
            }
            #expect((underlying as NSError).code == NSURLErrorCannotConnectToHost)
        }
    }

    @Test("withoutRequestURL strips nested failing URLs and keeps domain and code")
    func stripperKeepsTheCause() throws {
        let url = try #require(URL(string: "https://x.test/p?token=\(Self.secret)"))
        let nested = NSError(domain: "inner", code: 7, userInfo: [NSURLErrorFailingURLErrorKey: url])
        let outer = NSError(domain: "outer", code: 9, userInfo: [
            NSUnderlyingErrorKey: nested, failingURLStringKey: url.absoluteString,
            NSLocalizedDescriptionKey: "failed for \(url.absoluteString)"
        ])

        let cleaned = Transport.withoutRequestURL(outer) as NSError

        #expect(cleaned.domain == "outer" && cleaned.code == 9)
        for rendering in renderings(cleaned) {
            #expect(!rendering.contains(Self.secret))
        }
    }
}

extension TamgaClient {
    /// Any call under query auth will do; quick-validate is the simplest.
    fileprivate func getHealthOrValidate() async throws -> ValidationMeta {
        try await quickValidate("lic-1")
    }
}
