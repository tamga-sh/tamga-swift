import Crypto
import Foundation

/// A verified artifact download that did not end in the publisher's bytes.
public enum TamgaArtifactError: Error, Equatable, Sendable {
    /// Which published attribute the bytes disagreed with.
    public enum Field: String, Equatable, Sendable {
        case checksum
        case filesize
    }

    /// The artifact publishes no checksum this SDK can verify (none, or not SHA-256, SHA-384 or
    /// SHA-512). Nothing was downloaded.
    case notVerifiable(artifactId: String)
    /// The received bytes are not the published ones. Discard whatever reached the sink.
    case integrityMismatch(artifactId: String, field: Field, expected: String, actual: String)
    /// The artifact is larger than the caller's `maxBytes`.
    case tooLarge(artifactId: String, limit: Int64)
    /// Object storage answered something other than `200`.
    case storageRefused(artifactId: String, status: Int)
    /// The destination file could not be written.
    case fileWrite(message: String)
}

/// The digest a publisher declared, in either spelling the server accepts.
struct ArtifactChecksum: Equatable {
    enum Algorithm: Int {
        case sha256 = 32
        case sha384 = 48
        case sha512 = 64
    }

    let algorithm: Algorithm
    let digest: Data
    let text: String

    /// Hex or base64 (padded or not). The algorithm follows from the digest length, as on the
    /// server. `nil` for anything else, so MD5 and SHA-1 are never accepted.
    init?(_ published: String?) {
        guard let published, !published.isEmpty else { return nil }
        let isHex = published.count % 2 == 0 && published.allSatisfy(\.isHexDigit)
        var decoded: Data?
        if isHex, Algorithm(rawValue: published.count / 2) != nil {
            decoded = Self.hex(published)
        } else {
            let padding = String(repeating: "=", count: (4 - published.count % 4) % 4)
            decoded = Data(base64Encoded: published + padding)
        }
        guard let decoded, let algorithm = Algorithm(rawValue: decoded.count) else { return nil }
        self.algorithm = algorithm
        self.digest = decoded
        self.text = published
    }

    private static func hex(_ text: String) -> Data? {
        var data = Data(capacity: text.count / 2)
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            guard let byte = UInt8(text[index..<next], radix: 16) else { return nil }
            data.append(byte)
            index = next
        }
        return data
    }
}

/// Hashes and counts a download as it passes through, and judges it at the end.
final class ArtifactVerifier: @unchecked Sendable {
    private enum Hasher {
        case sha256(SHA256)
        case sha384(SHA384)
        case sha512(SHA512)
    }

    private let artifactId: String
    private let checksum: ArtifactChecksum
    private let expectedSize: Int64?
    private let maxBytes: Int64?
    private let write: @Sendable (Data) throws -> Void
    private let lock = NSLock()
    private var hasher: Hasher
    private var received: Int64 = 0
    private var recorded: (any Error)?

    init(artifactId: String, checksum: ArtifactChecksum, expectedSize: Int64?, maxBytes: Int64? = nil,
         write: @escaping @Sendable (Data) throws -> Void) {
        self.artifactId = artifactId
        self.checksum = checksum
        self.expectedSize = expectedSize
        self.maxBytes = maxBytes
        self.write = write
        switch checksum.algorithm {
        case .sha256: hasher = .sha256(SHA256())
        case .sha384: hasher = .sha384(SHA384())
        case .sha512: hasher = .sha512(SHA512())
        }
    }

    /// The first error `consume` threw, so the caller's own error can be rethrown unchanged.
    var failure: (any Error)? { lock.withLock { recorded } }

    /// Passes one chunk on. Bytes past the published size are never handed to the sink.
    func consume(_ data: Data) throws {
        try lock.withLock {
            do {
                received += Int64(data.count)
                if let expectedSize, received > expectedSize { throw sizeMismatch(expectedSize) }
                if let maxBytes, received > maxBytes {
                    throw TamgaArtifactError.tooLarge(artifactId: artifactId, limit: maxBytes)
                }
                update(data)
                try write(data)
            } catch {
                recorded = recorded ?? error
                throw error
            }
        }
    }

    /// Throws unless everything received matches what was published.
    func finish() throws {
        try lock.withLock {
            if let expectedSize, received != expectedSize { throw sizeMismatch(expectedSize) }
            let digest: Data
            switch hasher {
            case .sha256(let state): digest = Data(state.finalize())
            case .sha384(let state): digest = Data(state.finalize())
            case .sha512(let state): digest = Data(state.finalize())
            }
            guard digest == checksum.digest else {
                throw TamgaArtifactError.integrityMismatch(
                    artifactId: artifactId, field: .checksum, expected: checksum.text,
                    actual: digest.map { String(format: "%02x", $0) }.joined())
            }
        }
    }

    private func update(_ data: Data) {
        switch hasher {
        case .sha256(var state):
            state.update(data: data)
            hasher = .sha256(state)
        case .sha384(var state):
            state.update(data: data)
            hasher = .sha384(state)
        case .sha512(var state):
            state.update(data: data)
            hasher = .sha512(state)
        }
    }

    private func sizeMismatch(_ expected: Int64) -> TamgaArtifactError {
        .integrityMismatch(artifactId: artifactId, field: .filesize,
                           expected: String(expected), actual: String(received))
    }
}
