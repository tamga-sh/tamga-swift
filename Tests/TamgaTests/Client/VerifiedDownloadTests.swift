import Crypto
import Foundation
import Testing

@testable import Tamga

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// A storage double: hands `chunks` to the sink for a `200`, and records the request.
private actor MockFetcher: ArtifactFetching {
    let status: Int
    let chunks: [Data]
    private(set) var requests: [URLRequest] = []

    init(status: Int = 200, chunks: [Data]) {
        self.status = status
        self.chunks = chunks
    }

    nonisolated func fetch(
        _ request: URLRequest, consume: @escaping @Sendable (Data) throws -> Void
    ) async throws -> HTTPURLResponse {
        await record(request)
        if status == 200 {
            for chunk in chunks { try consume(chunk) }
        }
        guard let url = request.url,
              let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1",
                                             headerFields: [:])
        else { throw TamgaError.transport(message: "stub", underlying: nil) }
        return response
    }

    private func record(_ request: URLRequest) {
        requests.append(request)
    }
}

/// Collects what a sink received.
private final class Collected: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    var bytes: Data { lock.withLock { data } }
    func append(_ chunk: Data) { lock.withLock { data.append(chunk) } }
}

private struct SinkFailure: Error {}

@Suite("Verified artifact downloads")
struct VerifiedDownloadTests {
    private static let payload = Data("the installer bytes".utf8)
    private static let chunks = [Data("the installer ".utf8), Data("bytes".utf8)]

    private static func hex(_ digest: some Sequence<UInt8>) -> String {
        digest.map { String(format: "%02x", $0) }.joined()
    }

    private static var sha256Hex: String { hex(SHA256.hash(data: payload)) }

    private static func resource(checksum: String?, filesize: Int?) -> String {
        let sum = checksum.map { "\"\($0)\"" } ?? "null"
        let size = filesize.map(String.init) ?? "null"
        return """
        {"data":{"id":"art-1","type":"artifacts","attributes":{"filename":"a.bin",\
        "checksum":\(sum),"filesize":\(size),\
        "redirectUrl":"https://storage.example.test/a.bin?X-Amz-Signature=secret"}}}
        """
    }

    private func client(checksum: String?, filesize: Int? = VerifiedDownloadTests.payload.count) async -> TamgaClient {
        let performer = MockPerformer()
        await performer.enqueue(body: Self.resource(checksum: checksum, filesize: filesize))
        return TamgaClient.mocked(performer)
    }

    fileprivate static let publishedForms = [
        sha256Hex,
        sha256Hex.uppercased(),
        Data(SHA256.hash(data: payload)).base64EncodedString(),
        Data(SHA256.hash(data: payload)).base64EncodedString().replacingOccurrences(of: "=", with: ""),
        hex(SHA384.hash(data: payload)),
        Data(SHA512.hash(data: payload)).base64EncodedString()
    ]

    @Test("matching bytes pass, in every published spelling", arguments: VerifiedDownloadTests.publishedForms)
    func verifiesMatchingBytes(checksum: String) async throws {
        let client = await client(checksum: checksum)
        let fetcher = MockFetcher(chunks: Self.chunks)
        let sink = Collected()

        let artifact = try await client.downloadArtifact("art-1", fetcher: fetcher) { sink.append($0) }

        #expect(artifact.id == "art-1")
        #expect(sink.bytes == Self.payload)
        let request = await fetcher.requests.first
        #expect(request?.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(request?.value(forHTTPHeaderField: "Accept-Encoding") == "identity")
    }

    @Test("a wrong checksum is a typed mismatch")
    func rejectsWrongChecksum() async throws {
        let client = await client(checksum: String(repeating: "0", count: 64))

        let error = await #expect(throws: TamgaArtifactError.self) {
            try await client.downloadArtifact("art-1", fetcher: MockFetcher(chunks: Self.chunks)) { _ in }
        }

        guard case .integrityMismatch(_, let field, _, let actual)? = error else {
            Issue.record("expected a mismatch")
            return
        }
        #expect(field == .checksum)
        #expect(actual == Self.sha256Hex)
    }

    @Test("a wrong size is a mismatch, and surplus bytes never reach the sink", arguments: [5, 100])
    func rejectsWrongSize(filesize: Int) async throws {
        let client = await client(checksum: Self.sha256Hex, filesize: filesize)
        let sink = Collected()

        let error = await #expect(throws: TamgaArtifactError.self) {
            try await client.downloadArtifact("art-1", fetcher: MockFetcher(chunks: Self.chunks)) {
                sink.append($0)
            }
        }

        guard case .integrityMismatch(_, let field, _, _)? = error else {
            Issue.record("expected a mismatch")
            return
        }
        #expect(field == .filesize)
        #expect(sink.bytes.count <= filesize)
    }

    @Test("maxBytes refuses a larger artifact", arguments: [Int?.some(19), Int?.none])
    func refusesTooLarge(filesize: Int?) async throws {
        let client = await client(checksum: Self.sha256Hex, filesize: filesize)
        let sink = Collected()

        await #expect(throws: TamgaArtifactError.tooLarge(artifactId: "art-1", limit: 18)) {
            try await client.downloadArtifact(
                "art-1", maxBytes: 18, fetcher: MockFetcher(chunks: Self.chunks)) { sink.append($0) }
        }
        #expect(sink.bytes.count <= 18)
    }

    @Test("without a usable checksum nothing is downloaded", arguments: [
        String?.none, "d41d8cd98f00b204e9800998ecf8427e", "not a digest"
    ])
    func refusesUnverifiable(checksum: String?) async throws {
        let client = await client(checksum: checksum)
        let fetcher = MockFetcher(chunks: Self.chunks)

        await #expect(throws: TamgaArtifactError.notVerifiable(artifactId: "art-1")) {
            try await client.downloadArtifact("art-1", fetcher: fetcher) { _ in }
        }
        #expect(await fetcher.requests.isEmpty)
    }

    @Test("a storage refusal is reported with its status")
    func reportsStorageStatus() async throws {
        let client = await client(checksum: Self.sha256Hex)

        await #expect(throws: TamgaArtifactError.storageRefused(artifactId: "art-1", status: 403)) {
            try await client.downloadArtifact(
                "art-1", fetcher: MockFetcher(status: 403, chunks: [])) { _ in }
        }
    }

    @Test("the sink's own error comes back unchanged")
    func rethrowsSinkError() async throws {
        let client = await client(checksum: Self.sha256Hex)

        await #expect(throws: SinkFailure.self) {
            try await client.downloadArtifact("art-1", fetcher: MockFetcher(chunks: Self.chunks)) { _ in
                throw SinkFailure()
            }
        }
    }

    private func temporaryDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("tamga-download-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    @Test("a verified file appears at the destination")
    func writesTheFile() async throws {
        let client = await client(checksum: Self.sha256Hex)
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let destination = directory.appendingPathComponent("a.bin")

        try await client.downloadArtifact(
            "art-1", fetcher: MockFetcher(chunks: Self.chunks), to: destination)

        #expect(try Data(contentsOf: destination) == Self.payload)
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == ["a.bin"])
    }

    @Test("a failed verification leaves the old file and no partial one")
    func removesPartialOutput() async throws {
        let client = await client(checksum: String(repeating: "0", count: 64))
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let destination = directory.appendingPathComponent("a.bin")
        try Data("old".utf8).write(to: destination)

        await #expect(throws: TamgaArtifactError.self) {
            try await client.downloadArtifact(
                "art-1", fetcher: MockFetcher(chunks: Self.chunks), to: destination)
        }

        #expect(try Data(contentsOf: destination) == Data("old".utf8))
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == ["a.bin"])
    }

    @Test("the default fetcher streams a real socket")
    func defaultFetcherStreams() async throws {
        let server = try #require(LoopbackServer(behaviour: .body(declaredLength: 100_000, actualBytes: 100_000)))
        defer { server.stop() }
        let url = try #require(URL(string: server.baseURL))
        let sink = Collected()

        let response = try await URLSessionArtifactFetcher().fetch(URLRequest(url: url)) { sink.append($0) }

        #expect(response.statusCode == 200)
        #expect(sink.bytes.count == 100_000)
    }

    @Test("a fetch cancelled before it starts still finishes", .timeLimit(.minutes(1)))
    func cancelledBeforeStartFinishes() async throws {
        let url = try #require(URL(string: "http://127.0.0.1:9/"))
        let transport = URLSessionTransport(configuration: .ephemeral, maxResponseBytes: 1_000)
        let request = URLRequest(url: url)

        let buffered = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            _ = try await transport.perform(request)
        }
        await #expect(throws: (any Error).self) { try await buffered.value }

        let streamed = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            _ = try await URLSessionArtifactFetcher().fetch(request) { _ in }
        }
        await #expect(throws: (any Error).self) { try await streamed.value }
    }

    @Test("the default fetcher does not follow a redirect")
    func defaultFetcherRefusesRedirects() async throws {
        let target = try #require(LoopbackServer(behaviour: .body(declaredLength: 1, actualBytes: 1)))
        defer { target.stop() }
        let server = try #require(
            LoopbackServer(behaviour: .redirect(status: 302, reason: "Found", to: target.baseURL)))
        defer { server.stop() }
        let url = try #require(URL(string: server.baseURL))
        let sink = Collected()

        let response = try await URLSessionArtifactFetcher().fetch(URLRequest(url: url)) { sink.append($0) }

        #expect(response.statusCode == 302)
        #expect(sink.bytes.isEmpty)
        #expect(target.acceptedConnections == 0)
    }
}
