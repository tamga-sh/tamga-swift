import Foundation

/// Small, bounded, errno-aware file reads for the Linux reader.
///
/// `Data(contentsOf:)` and `String(contentsOfFile:)` collapse every failure
/// into one `CocoaError`, which loses the distinction the contract draws
/// between `permission-denied`, `missing` and `io-error`, so this goes to
/// `open(2)` directly. Reads are capped: sysfs and procfs files are tiny, and a
/// hostile or broken mount must not be able to make this allocate without bound.
enum HardwareFileIO {
    /// More than any sysfs attribute or `/proc/self/mountinfo` a real machine produces.
    static let maxBytes = 1 << 20

    /// Maps an errno from a failed read onto the contract's reasons.
    static func reason(forErrno code: Int32) -> HardwareUnavailableReason {
        switch code {
        case EACCES, EPERM: return .permissionDenied
        case ENOENT, ENOTDIR: return .missing
        default: return .ioError(code: code)
        }
    }

    /// The file's bytes as text.
    static func readText(_ path: String) -> Result<String, HardwareUnavailableReason> {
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
        // Not valid UTF-8 means no legitimate identifier: treat it as no value.
        guard let text = String(bytes: bytes.prefix(maxBytes), encoding: .utf8) else {
            return .failure(.missing)
        }
        return .success(text)
    }

    /// Entry names of a directory, in bytewise order.
    static func sortedEntries(_ path: String) -> Result<[String], HardwareUnavailableReason> {
        guard let entries = try? FileManager.default.contentsOfDirectory(atPath: path) else {
            return .failure(directoryReason(path))
        }
        return .success(entries.sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) })
    }

    /// The path with every symlink resolved.
    static func resolved(_ path: String) -> String {
        URL(fileURLWithPath: path).resolvingSymlinksInPath().path
    }

    static func exists(_ path: String) -> Bool {
        FileManager.default.fileExists(atPath: path)
    }

    /// `contentsOfDirectory` does not surface errno, so classify with a probe.
    private static func directoryReason(_ path: String) -> HardwareUnavailableReason {
        let handle = opendir(path)
        if let handle {
            closedir(handle)
            return .ioError(code: EIO)
        }
        return reason(forErrno: errno)
    }
}
