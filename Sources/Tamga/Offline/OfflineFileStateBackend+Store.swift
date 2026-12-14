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

extension OfflineFileStateBackend {
    /// Writes `data` to a new `0600` temporary file, syncs it and renames it over the record.
    /// Once the rename has landed the record is stored: the directory sync after it is best
    /// effort, because reporting a write that did happen as failed would make the caller retry
    /// or roll back something that is already durable.
    public func store(_ data: Data) throws {
        try Self.makeDirectories(directory)
        try refuseNonRegularEntry()
        sweepStaleTemps()
        let temp = try writeTemp(data)
        guard rename(temp, path) == 0 else {
            let code = errno
            unlink(temp)
            throw Self.failure("write", code)
        }
        try? syncDirectory(directory)
    }

    /// Holds an exclusive advisory lock on the sibling lock file for the length of `body`. The lock
    /// is released when the descriptor closes, also if the process dies. Only a writer gets here
    /// (the directory is created if it is missing): callers that find nothing to write never take
    /// the lock, so a read never creates anything.
    public func withExclusiveAccess<Result>(_ body: () throws -> Result) throws -> Result {
        try Self.makeDirectories(directory)
        let descriptor = try openLockFile()
        defer { close(descriptor) }
        try acquire(descriptor)
        return try body()
    }

    private func openLockFile() throws -> Int32 {
        let descriptor = open(lockPath, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw Self.failure("open the lock file of", errno) }
        var status = stat()
        guard fstat(descriptor, &status) == 0, (status.st_mode & S_IFMT) == S_IFREG else {
            close(descriptor)
            throw TamgaOfflineError.stateBackend("the lock file \(lockPath) is not a regular file; remove it by hand")
        }
        return descriptor
    }

    /// Polls `LOCK_NB` so the wait is bounded by one monotonic deadline that every retry checks
    /// (an interrupted call included, so no path can spin past it); any error other than "held by
    /// someone else" (a file system with no locking) is final: running unprotected would lose
    /// updates silently.
    private func acquire(_ descriptor: Int32) throws {
        let clock = ContinuousClock()
        let deadline = clock.now + .milliseconds(Int(lockTimeoutSeconds * 1000))
        while flock(descriptor, LOCK_EX | LOCK_NB) != 0 {
            let code = errno
            guard code == EWOULDBLOCK || code == EAGAIN || code == EINTR else { throw Self.failure("lock", code) }
            guard clock.now < deadline else {
                throw TamgaOfflineError.stateBackend(
                    "timed out waiting for the offline state lock \(lockPath); another process holds it")
            }
            usleep(10_000)
        }
    }

    static func syncDirectoryBestEffort(_ directory: String) throws {
        let descriptor = open(directory, O_RDONLY | O_CLOEXEC)
        guard descriptor >= 0 else { throw failure("sync the directory of", errno) }
        defer { close(descriptor) }
        guard fsync(descriptor) == 0 else { throw failure("sync the directory of", errno) }
    }

    /// `mkdir -p` with mode `0700` for what it creates; an existing directory keeps its mode.
    static func makeDirectories(_ directory: String) throws {
        var current = directory.hasPrefix("/") ? "/" : ""
        for component in directory.split(separator: "/", omittingEmptySubsequences: true) {
            current += (current.isEmpty || current == "/" ? "" : "/") + component
            if mkdir(current, 0o700) != 0, errno != EEXIST {
                throw failure("create the directory of", errno)
            }
        }
        var status = stat()
        guard stat(directory, &status) == 0, (status.st_mode & S_IFMT) == S_IFDIR else {
            throw TamgaOfflineError.stateBackend("\(directory) is not a directory; remove it and try again")
        }
    }

    /// A directory or any other non-regular entry (FIFO, socket, device) at the state path is
    /// never replaced or deleted: the caller removes it. A symbolic link is different: the rename
    /// replaces the link itself and never follows it, so planting one cannot block recovery.
    private func refuseNonRegularEntry() throws {
        var status = stat()
        guard lstat(path, &status) == 0 else { return }
        let kind = status.st_mode & S_IFMT
        guard kind == S_IFREG || kind == S_IFLNK else {
            throw TamgaOfflineError.stateBackend(
                "\(path) is not a regular file; the SDK never deletes it, remove it by hand and retry")
        }
    }

    private func writeTemp(_ data: Data) throws -> String {
        var suffix = [UInt8](repeating: 0, count: 8)
        for index in suffix.indices { suffix[index] = UInt8.random(in: .min ... .max) }
        let name = Self.tempPrefix + suffix.map { String(format: "%02x", $0) }.joined() + Self.tempSuffix
        let temp = directory + "/" + name
        let descriptor = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw Self.failure("write", errno) }
        do {
            // umask can only remove bits; the temp file must stay owner-writable and no wider.
            guard fchmod(descriptor, 0o600) == 0 else { throw Self.failure("write", errno) }
            try Self.writeAll(descriptor, data)
            guard fsync(descriptor) == 0 else { throw Self.failure("write", errno) }
        } catch {
            close(descriptor)
            unlink(temp)
            throw error
        }
        guard close(descriptor) == 0 else {
            let code = errno
            unlink(temp)
            throw Self.failure("write", code)
        }
        return temp
    }

    private static func writeAll(_ descriptor: Int32, _ data: Data) throws {
        try data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let written = write(descriptor, raw.baseAddress.map { $0 + offset }, raw.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw failure("write", errno)
                }
                offset += written
            }
        }
    }

    /// Removes this backend's own temporary files that a crashed write left behind, but only
    /// those older than a minute. Failures are ignored: a leftover is clutter, never a wrong
    /// record.
    private func sweepStaleTemps() {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: directory) else { return }
        let now = Date()
        for name in names where name.hasPrefix(Self.tempPrefix) && name.hasSuffix(Self.tempSuffix) {
            let entry = directory + "/" + name
            // `attributesOfItem` is an lstat: a symlink reports itself, not its target.
            guard let attributes = try? FileManager.default.attributesOfItem(atPath: entry),
                  attributes[.type] as? FileAttributeType == .typeRegular,
                  let modified = attributes[.modificationDate] as? Date,
                  now.timeIntervalSince(modified) >= TimeInterval(Self.staleTempSeconds) else { continue }
            unlink(entry)
        }
    }
}
