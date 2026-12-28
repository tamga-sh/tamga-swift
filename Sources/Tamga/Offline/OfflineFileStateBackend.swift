import Foundation

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#else
#error("the offline file backend needs Darwin, Glibc or Musl")
#endif

/// Keeps the record in one file in a directory it owns.
///
/// A write goes to a temporary file in the same directory (`0600`), is synced and is renamed
/// over the record, so an interrupted write leaves the previous record intact; the directory
/// sync after the rename is best effort and never turns a write that landed into an error. A
/// directory this backend creates is `0700`; one that already exists is never re-chmodded (its
/// mode is the caller's). Leftover temporary files of an interrupted write are swept by the next
/// `store`, but only those older than a minute, so a write in flight elsewhere is safe.
///
/// A read refuses a symbolic link, a file that is not regular and anything over 2 MiB
/// (`TamgaOfflineError.stateTampered`), judging the opened handle only: a file that a
/// concurrent store legitimately replaced is not tampering. `store` renames over a symbolic
/// link, replacing the link itself and never following it, so a planted link cannot block the
/// recovery. A directory or other non-regular entry at the state path is never deleted: `store`
/// fails and names the path so the caller removes it.
///
/// Every read-modify-write holds an exclusive `flock` on `offline-state.lock` next to the record,
/// so two processes cannot lose each other's updates. The lock file is opened without following
/// links, must be a regular file and is created `0600`. Waiting for the lock is bounded (10
/// seconds), after which the call fails with a backend error; a file system that cannot lock
/// (some network mounts) fails the same way instead of running unprotected.
///
/// The owner and mode of the lock and state files are not checked: in a directory other users
/// can write to, another user could hold the lock or plant files to make calls fail (a denial of
/// service, never a way to change the record). Keep the state directory private (`0700`, which is
/// what this backend creates).
///
/// There is no default directory on iOS: the application passes one (see
/// `OfflineStateDirectory.default(accountId:productId:)`).
public struct OfflineFileStateBackend: OfflineStateBackend {
    /// Per SDK (`offline-state-<sdk>-v1.bin`): two SDKs sharing a directory must not open each
    /// other's record, which they would authenticate and then misparse.
    static let fileName = "offline-state-swift-v1.bin"
    static let lockFileName = "offline-state.lock"
    static let tempPrefix = ".state-"
    static let tempSuffix = ".tmp"
    /// A sealed record is a few kilobytes: anything larger is not one.
    static let maxFileBytes = 2 << 20
    /// How old a leftover temporary file must be before `store` removes it.
    static let staleTempSeconds = 60

    /// The directory holding the record, as an absolute path (a relative one is resolved against
    /// the current directory when the backend is created, so a later `chdir` cannot move it).
    public let directory: String
    private let recordName: String
    private let lockName: String

    let syncDirectory: @Sendable (String) throws -> Void
    /// Opens the record for reading, returning the descriptor or -1 with `errno` set.
    let openRecord: @Sendable (String) -> Int32

    /// The longest a caller waits for the lock before it fails with a backend error.
    var lockTimeoutSeconds = 10.0

    /// Creates a backend that stores its record in `directory`. Nothing is touched on disk
    /// until the first `store`.
    public init(directory: String) throws {
        try self.init(directory: directory, recordName: Self.fileName, lockName: Self.lockFileName)
    }

    /// A second record, with its own lock, in a directory that may already hold the default one.
    init(directory: String, recordName: String, lockName: String) throws {
        guard !directory.isEmpty else {
            throw TamgaOfflineError.invalidConfiguration("the state directory is empty")
        }
        self.init(directory: directory, syncDirectory: Self.syncDirectoryBestEffort,
                  recordName: recordName, lockName: lockName)
    }

    /// Test seam: lets a test make the directory sync or the open of the record fail.
    init(
        directory: String, syncDirectory: @escaping @Sendable (String) throws -> Void,
        openRecord: @escaping @Sendable (String) -> Int32 = OfflineFileStateBackend.openNoFollow,
        recordName: String = OfflineFileStateBackend.fileName,
        lockName: String = OfflineFileStateBackend.lockFileName
    ) {
        self.recordName = recordName
        self.lockName = lockName
        self.directory = Self.absolute(directory)
        self.syncDirectory = syncDirectory
        self.openRecord = openRecord
    }

    var path: String { directory + "/" + recordName }

    var lockPath: String { directory + "/" + lockName }

    private static func absolute(_ directory: String) -> String {
        guard !directory.hasPrefix("/") else { return directory }
        let base = FileManager.default.currentDirectoryPath
        return URL(fileURLWithPath: directory, relativeTo: URL(fileURLWithPath: base, isDirectory: true))
            .standardizedFileURL.path
    }

    // MARK: - Load

    public func load() throws -> Data? {
        let descriptor = openRecord(path)
        guard descriptor >= 0 else {
            switch errno {
            case ENOENT, ENOTDIR: return nil
            case ELOOP, ENXIO, EOPNOTSUPP, ENODEV:
                let code = errno
                // These errnos are only evidence: a regular file on a flaky FUSE or network mount
                // can fail with them too, and "tampered" starts the recovery that overwrites the
                // record. Tampering is what the entry itself says it is (A30b).
                if Self.isNotARecord(path) { throw TamgaOfflineError.stateTampered }
                throw Self.failure("read", code)
            default: throw Self.failure("read", errno)
            }
        }
        defer { close(descriptor) }
        var status = stat()
        guard fstat(descriptor, &status) == 0 else { throw Self.failure("read", errno) }
        guard (status.st_mode & S_IFMT) == S_IFREG, Int64(status.st_size) <= Self.maxFileBytes else {
            throw TamgaOfflineError.stateTampered
        }
        return try Self.readAll(descriptor)
    }

    /// Whether `lstat` finds something at `path` that is not a regular file: a symlink, a socket,
    /// a FIFO, a device or a directory.
    private static func isNotARecord(_ path: String) -> Bool {
        var status = stat()
        guard lstat(path, &status) == 0 else { return false }
        return (status.st_mode & S_IFMT) != S_IFREG
    }

    static func openNoFollow(_ path: String) -> Int32 {
        // O_NONBLOCK so that a FIFO planted at the path cannot hang the open.
        open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    }

    private static func readAll(_ descriptor: Int32) throws -> Data {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = read(descriptor, &buffer, buffer.count)
            if count < 0 {
                if errno == EINTR { continue }
                throw failure("read", errno)
            }
            if count == 0 { return data }
            data.append(contentsOf: buffer[0..<count])
            if data.count > maxFileBytes { throw TamgaOfflineError.stateTampered }
        }
    }

    static func failure(_ action: String, _ code: Int32) -> TamgaOfflineError {
        .stateBackend("could not \(action) the offline state: \(String(cString: strerror(code)))")
    }
}
