import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

/// Downloads that are only reported successful once the bytes match the published checksum and
/// size.
extension TamgaClient {
    /// Streams an artifact into `sink`, verifying it as it goes.
    ///
    /// The bytes are fetched from the presigned URL with no credential. **`sink` has already
    /// received data when a mismatch is detected**: nothing it wrote is trustworthy until this
    /// call returns. Use `downloadArtifact(_:ttl:fetcher:to:)` to have partial output removed
    /// for you. Size is checked only when the artifact publishes one.
    ///
    /// - Parameter maxBytes: refuse a larger artifact with `.tooLarge`. `nil`, the default, sets
    ///   no limit of its own: the download is bounded only by the published size, and not at
    ///   all when none is published.
    /// - Returns: the artifact whose checksum the bytes matched.
    /// - Throws: `TamgaArtifactError`; whatever `sink` threw; or `TamgaError` as
    ///   `downloadArtifact(_:ttl:)` does.
    @discardableResult
    public func downloadArtifact(
        _ artifactId: String,
        ttl: Int? = nil,
        maxBytes: Int64? = nil,
        fetcher: any ArtifactFetching = URLSessionArtifactFetcher(),
        into sink: @escaping @Sendable (Data) throws -> Void
    ) async throws -> Artifact {
        let download = try await downloadArtifact(artifactId, ttl: ttl)
        guard let checksum = ArtifactChecksum(download.artifact.checksum) else {
            throw TamgaArtifactError.notVerifiable(artifactId: artifactId)
        }
        if let maxBytes, let size = download.artifact.filesize, size > maxBytes {
            throw TamgaArtifactError.tooLarge(artifactId: artifactId, limit: maxBytes)
        }
        let verifier = ArtifactVerifier(
            artifactId: artifactId, checksum: checksum,
            expectedSize: download.artifact.filesize, maxBytes: maxBytes, write: sink)

        var request = URLRequest(url: download.url)
        // The published checksum is over the stored bytes, so no content coding may be applied.
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        let response: HTTPURLResponse
        do {
            response = try await fetcher.fetch(request) { try verifier.consume($0) }
        } catch {
            if let failure = verifier.failure { throw failure }
            // The presigned URL carries its signature in the query string.
            throw TamgaError.transport(
                message: "The artifact download failed.",
                underlying: Transport.withoutRequestURL(error))
        }
        if let failure = verifier.failure { throw failure }
        guard response.statusCode == 200 else {
            throw TamgaArtifactError.storageRefused(
                artifactId: artifactId, status: response.statusCode)
        }
        try verifier.finish()
        return download.artifact
    }

    /// Downloads an artifact to `destination`, which exists only if the bytes verified.
    ///
    /// The data goes to a new `0600` file beside the destination and is renamed over it after
    /// verification; on any failure that file is removed and an existing destination is left as
    /// it was.
    @discardableResult
    public func downloadArtifact(
        _ artifactId: String,
        ttl: Int? = nil,
        maxBytes: Int64? = nil,
        fetcher: any ArtifactFetching = URLSessionArtifactFetcher(),
        to destination: URL
    ) async throws -> Artifact {
        let part = try PartFile(beside: destination)
        defer { part.discard() }
        let artifact = try await downloadArtifact(
            artifactId, ttl: ttl, maxBytes: maxBytes, fetcher: fetcher
        ) {
            try part.append($0)
        }
        try part.commit()
        return artifact
    }
}

/// The temporary file a verified download is written to.
private final class PartFile: @unchecked Sendable {
    private let destination: String
    private let path: String
    private let lock = NSLock()
    private var descriptor: Int32
    private var committed = false

    init(beside destination: URL) throws {
        guard destination.isFileURL else {
            throw TamgaArtifactError.fileWrite(message: "the destination is not a file URL")
        }
        self.destination = destination.path
        let name = ".\(destination.lastPathComponent).part-\(UUID().uuidString.lowercased())"
        path = destination.deletingLastPathComponent().appendingPathComponent(name).path
        descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw Self.failure("create", errno) }
    }

    func append(_ data: Data) throws {
        try lock.withLock {
            try data.withUnsafeBytes { raw in
                var offset = 0
                while offset < raw.count {
                    let written = write(descriptor, raw.baseAddress.map { $0 + offset }, raw.count - offset)
                    if written < 0 {
                        if errno == EINTR { continue }
                        throw Self.failure("write", errno)
                    }
                    offset += written
                }
            }
        }
    }

    func commit() throws {
        try lock.withLock {
            guard fsync(descriptor) == 0 else { throw Self.failure("sync", errno) }
            let closed = close(descriptor)
            descriptor = -1
            guard closed == 0 else { throw Self.failure("close", errno) }
            guard rename(path, destination) == 0 else { throw Self.failure("rename", errno) }
            committed = true
        }
    }

    /// Removes the temporary file unless `commit` moved it into place.
    func discard() {
        lock.withLock {
            if descriptor >= 0 {
                _ = close(descriptor)
                descriptor = -1
            }
            if !committed { _ = unlink(path) }
        }
    }

    private static func failure(_ action: String, _ code: Int32) -> TamgaArtifactError {
        .fileWrite(message: "could not \(action) the download: \(String(cString: strerror(code)))")
    }
}
