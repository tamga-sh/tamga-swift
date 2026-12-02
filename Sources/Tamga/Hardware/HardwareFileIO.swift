import Foundation

/// Small, bounded, errno-aware file reads for the Linux reader.
///
/// `Data(contentsOf:)` collapses every failure into one `CocoaError`, which
/// loses the distinction the contract draws between `permission-denied`,
/// `missing` and `io-error`, so this goes to `open(2)` directly. Reads are
/// capped: sysfs and procfs files are tiny, and a hostile or broken mount must
/// not be able to make this allocate without bound. Bytes, not text, because a
/// value is judged byte by byte.
/// Test seam: returns an errno to fail a read of `path` with, or `nil` to read the real file. `EACCES`
/// cannot be provoked portably with file modes (the CI Linux job runs as root), so tests inject it here.
typealias HardwareFileFaults = @Sendable (String) -> Int32?

enum HardwareFileIO {
    /// More than any sysfs attribute or `/proc/self/mountinfo` a real machine produces.
    static let maxBytes = 1 << 20

    /// Maps an errno from a failed read onto the contract's reasons, literally: `EACCES` is
    /// `permission-denied`, `ENOENT` is `missing`, and every other error (`EPERM`, `ENOTDIR`, `EIO`, ...)
    /// is `io-error` carrying the OS code.
    static func reason(forErrno code: Int32) -> HardwareUnavailableReason {
        switch code {
        case EACCES: return .permissionDenied
        case ENOENT: return .missing
        default: return .ioError(code: code)
        }
    }

    static func readBytes(
        _ path: String, faults: HardwareFileFaults? = nil
    ) -> Result<[UInt8], HardwareUnavailableReason> {
        if let injected = faults?(path) { return .failure(reason(forErrno: injected)) }
        let descriptor = open(path, O_RDONLY | O_CLOEXEC)
        guard descriptor >= 0 else { return .failure(reason(forErrno: errno)) }
        defer { close(descriptor) }

        var bytes = [UInt8]()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while bytes.count < maxBytes {
            let count = read(descriptor, &chunk, chunk.count)
            if count < 0 {
                if errno == EINTR { continue }
                return .failure(reason(forErrno: errno))
            }
            if count == 0 { break }
            bytes.append(contentsOf: chunk[0..<count])
        }
        return .success(Array(bytes.prefix(maxBytes)))
    }

    /// Streams a file line by line (LF only) to `body`, reading it to the end.
    ///
    /// There is no cap on the file, only on one line. `/proc/self/mountinfo` is
    /// the reason: it grows with the number of mounts (a container host has
    /// hundreds), and a size cap silently drops the root mount, which would
    /// make the Linux default fall from `boot-disk-serial` to a weaker source.
    /// Returns the failure reason, or `nil` when the whole file was read.
    static func forEachLine(
        _ path: String, faults: HardwareFileFaults? = nil, _ body: ([UInt8]) -> Void
    ) -> HardwareUnavailableReason? {
        if let injected = faults?(path) { return reason(forErrno: injected) }
        let descriptor = open(path, O_RDONLY | O_CLOEXEC)
        guard descriptor >= 0 else { return reason(forErrno: errno) }
        defer { close(descriptor) }

        var line = [UInt8]()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = read(descriptor, &chunk, chunk.count)
            if count < 0 {
                if errno == EINTR { continue }
                return reason(forErrno: errno)
            }
            if count == 0 { break }
            for byte in chunk[0..<count] {
                if byte == 0x0A {
                    body(line)
                    line.removeAll(keepingCapacity: true)
                } else if line.count < maxLineBytes {
                    line.append(byte)
                }
            }
        }
        if !line.isEmpty { body(line) }
        return nil
    }

    /// One line, not the file: no real mountinfo line is near this long.
    static let maxLineBytes = 1 << 20

    /// A file as an ordered-fallback candidate: a file that does not exist is
    /// absent; any other failure exists but is unusable.
    static func candidate(
        _ path: String, faults: HardwareFileFaults? = nil, normalise: ([UInt8]) -> HardwareRead
    ) -> HardwareCandidate {
        switch readBytes(path, faults: faults) {
        case .success(let bytes): return .present(normalise(bytes))
        case .failure(.missing): return .absent
        case .failure(let reason): return .present(.failure(reason))
        }
    }

    /// Entry names of a directory, in bytewise order.
    static func sortedEntries(_ path: String) -> [String]? {
        guard let entries = try? FileManager.default.contentsOfDirectory(atPath: path) else { return nil }
        return entries.sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
    }

    /// The path with every symlink resolved, or `nil` if it does not exist.
    static func resolved(_ path: String) -> String? {
        guard let real = realpath(path, nil) else { return nil }
        defer { free(real) }
        return String(cString: real)
    }

    static func exists(_ path: String) -> Bool {
        FileManager.default.fileExists(atPath: path)
    }

    static func isDirectory(_ path: String) -> Bool {
        var isDirectory: ObjCBool = false
        return FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory) && isDirectory.boolValue
    }

    /// The text a symlink holds, or `nil` if the path is not a symlink.
    static func linkTarget(_ path: String) -> String? {
        try? FileManager.default.destinationOfSymbolicLink(atPath: path)
    }
}
