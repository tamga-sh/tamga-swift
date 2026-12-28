import Foundation
import Testing

@testable import Tamga

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

@Suite("Release reads")
struct ReleaseReadTests {
    private static let release = """
    {"id":"rel-1","type":"releases","attributes":{"productId":"prod-9","version":"2.0.0",\
    "channel":"stable","status":"PUBLISHED","metadata":{},\
    "created":"2026-08-01T00:00:00Z","updated":"2026-08-02T00:00:00Z"}}
    """

    private static func query(_ request: URLRequest?) -> [String: String] {
        guard let url = request?.url,
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems
        else { return [:] }
        return Dictionary(items.map { ($0.name, $0.value ?? "") }, uniquingKeysWith: { first, _ in first })
    }

    @Test("listReleases sends the filters and decodes the page")
    func listReleases() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: """
        {"data":[\(Self.release)],"meta":{"page":{"number":2,"size":10,"total":11,"totalPages":2}}}
        """)

        let page = try await TamgaClient.mocked(performer).listReleases(options: ListReleasesOptions(
            pageNumber: 2, pageSize: 10, productIds: ["p1", "p2"], channels: ["stable"],
            statuses: ["PUBLISHED"], query: "2.0", sort: "version", descending: true))

        let request = await performer.request(at: 0)
        #expect(request?.url?.path == "/v1/accounts/acct-123/releases")
        let expected: [String: String] = [
            "page[number]": "2", "page[size]": "10", "filter[product]": "p1,p2",
            "filter[channel]": "stable", "filter[status]": "PUBLISHED", "filter[q]": "2.0",
            "sort": "version", "order": "desc"
        ]
        #expect(Self.query(request) == expected)
        #expect(page.items.map(\.version) == ["2.0.0"])
        #expect(page.pageInfo == PageInfo(number: 2, size: 10, total: 11, totalPages: 2))
    }

    @Test("default options send only the page size")
    func defaultOptions() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: #"{"data":[]}"#)

        _ = try await TamgaClient.mocked(performer).listReleases()

        let request = await performer.request(at: 0)
        #expect(Self.query(request) == ["page[size]": "100"])
    }

    @Test("getRelease reads one release")
    func getRelease() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: #"{"data":\#(Self.release)}"#)

        let release = try await TamgaClient.mocked(performer).getRelease("rel-1")

        let path = await performer.request(at: 0)?.url?.path
        #expect(path == "/v1/accounts/acct-123/releases/rel-1")
        #expect(release.productId == "prod-9")
    }

    @Test("new and unknown error codes surface status, code and detail", arguments: [
        (409, TamgaAPIErrorCode.artifactNotReady),
        (400, TamgaAPIErrorCode.invalidQuery),
        (400, TamgaAPIErrorCode.invalidPath),
        (400, TamgaAPIErrorCode.invalidRequestBody),
        (415, TamgaAPIErrorCode.unsupportedMediaType),
        (422, TamgaAPIErrorCode.unprocessableBody),
        (418, "SOMETHING_NEW")
    ])
    func errorCodes(status: Int, code: String) async throws {
        let performer = MockPerformer()
        await performer.enqueue(status: status, body: #"{"errors":[{"code":"\#(code)","detail":"why"}]}"#)

        do {
            _ = try await TamgaClient.mocked(performer).getRelease("rel-1")
            Issue.record("expected \(code)")
        } catch TamgaError.api(let error) {
            #expect(error.httpStatus == status)
            #expect(error.code == code)
            #expect(error.detail == "why")
        }
    }
}
