import Foundation
import Synchronization
import Testing

@testable import Tamga

#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

@Suite("Offline file state backend")
struct OfflineFileStateBackendTests {
    private func scratch() throws -> String {
        let path = NSTemporaryDirectory() + "tamga-offline-\(UUID().uuidString.lowercased())"
        return path
    }

    private func cleanup(_ path: String) { try? FileManager.default.removeItem(atPath: path) }

    private func mode(_ path: String) throws -> Int {
        let attributes = try FileManager.default.attributesOfItem(atPath: path)
        return (attributes[.posixPermissions] as? Int ?? 0) & 0o777
    }

    @Test("a missing file is nil and a stored record comes back")
    func roundTrip() throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        let backend = try OfflineFileStateBackend(directory: dir)
        #expect(try backend.load() == nil)
        try backend.store(Data([1, 2, 3]))
        #expect(try backend.load() == Data([1, 2, 3]))
        try backend.store(Data([9]))
        #expect(try backend.load() == Data([9]))
        let names = try FileManager.default.contentsOfDirectory(atPath: dir)
        #expect(names == [OfflineFileStateBackend.fileName])
    }

    @Test("the directory is created 0700 with its parents and the file 0600")
    func permissions() throws {
        let parent = try scratch()
        defer { cleanup(parent) }
        let dir = parent + "/a/b"
        let backend = try OfflineFileStateBackend(directory: dir)
        try backend.store(Data([1]))
        #expect(try mode(dir) == 0o700)
        #expect(try mode(dir + "/" + OfflineFileStateBackend.fileName) == 0o600)
    }

    @Test("an existing directory keeps its mode")
    func existingDirectoryIsNotChmodded() throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        try FileManager.default.createDirectory(
            atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        try OfflineFileStateBackend(directory: dir).store(Data([1]))
        #expect(try mode(dir) == 0o755)
    }

    @Test("an empty directory name is refused")
    func emptyDirectory() {
        #expect(throws: TamgaOfflineError.self) { try OfflineFileStateBackend(directory: "") }
    }

    @Test("a symlink at the state path is tampering on load and is replaced itself, never followed, on store")
    func symlink() throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        let backend = try OfflineFileStateBackend(directory: dir)
        try backend.store(Data([1]))
        let target = dir + "/target"
        try Data([7, 7]).write(to: URL(fileURLWithPath: target))
        let path = dir + "/" + OfflineFileStateBackend.fileName
        try FileManager.default.removeItem(atPath: path)
        try FileManager.default.createSymbolicLink(atPath: path, withDestinationPath: target)
        #expect(throws: TamgaOfflineError.stateTampered) { try backend.load() }
        try backend.store(Data([2]))
        #expect(try backend.load() == Data([2]))
        #expect((try? FileManager.default.destinationOfSymbolicLink(atPath: path)) == nil)
        #expect(try Data(contentsOf: URL(fileURLWithPath: target)) == Data([7, 7]))
    }

    @Test("a directory at the state path is tampering on load and a named failure on store")
    func directoryAtPath() throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        let path = dir + "/" + OfflineFileStateBackend.fileName
        try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
        let backend = try OfflineFileStateBackend(directory: dir)
        #expect(throws: TamgaOfflineError.stateTampered) { try backend.load() }
        #expect {
            try backend.store(Data([2]))
        } throws: { error in
            guard case TamgaOfflineError.stateBackend(let message) = error else { return false }
            return message.contains(path) && message.contains("remove it by hand")
        }
        #expect(FileManager.default.fileExists(atPath: path))
    }

    @Test("a relative directory is made absolute when the backend is created")
    func relativeDirectory() throws {
        let backend = try OfflineFileStateBackend(directory: "relative/offline-state")
        #expect(backend.directory.hasPrefix("/"))
        #expect(backend.directory.hasSuffix("/relative/offline-state"))
        #expect(backend.directory.hasPrefix(FileManager.default.currentDirectoryPath))
    }

    @Test("two backends on one directory never lose an update made under the exclusive lock")
    func exclusiveAccess() async throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        try OfflineFileStateBackend(directory: dir).store(Data([0]))
        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<6 {
                group.addTask {
                    let backend = try OfflineFileStateBackend(directory: dir)
                    for _ in 0..<20 {
                        try backend.withExclusiveAccess {
                            let current = try backend.load() ?? Data([0])
                            try backend.store(Data([(current.first ?? 0) + 1]))
                        }
                    }
                }
            }
            try await group.waitForAll()
        }
        #expect(try OfflineFileStateBackend(directory: dir).load() == Data([120]))
        #expect(try mode(dir + "/" + OfflineFileStateBackend.lockFileName) == 0o600)
    }

    @Test("reading or listing with no state directory never creates it")
    func readsNeverCreateTheDirectory() throws {
        let parent = try scratch()
        defer { cleanup(parent) }
        let dir = parent + "/never"
        let activator = try OfflineActivator(config: OfflineConfig(
            accountId: "01936f3e-0000-7000-8000-00000000a001", productId: "01936f3e-0000-7000-8000-00000000d001",
            licenseKey: "KEY", fingerprint: OfflineFingerprint(custom: "fp"), trustedKeys: [TestMlDsaKey().signingKey],
            state: OfflineFileStateBackend(directory: dir)))
        #expect(try activator.status().state == .none)
        #expect(try activator.pendingReceipts().isEmpty)
        try activator.discardPending()
        try activator.clearDeactivationReceipt(jti: "x")
        #expect(throws: TamgaOfflineError.stateMissing) { try activator.verifyInstalled() }
        #expect(!FileManager.default.fileExists(atPath: dir))
    }

    @Test("a lock file that is a symlink or a directory is refused with a backend error")
    func lockFileMustBeRegular() throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        let backend = try OfflineFileStateBackend(directory: dir)
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let lock = dir + "/" + OfflineFileStateBackend.lockFileName
        try FileManager.default.createSymbolicLink(atPath: lock, withDestinationPath: dir + "/elsewhere")
        #expect(throws: TamgaOfflineError.self) { try backend.withExclusiveAccess { 1 } }
        #expect(!FileManager.default.fileExists(atPath: dir + "/elsewhere"))
        #expect(unlink(lock) == 0)
        try FileManager.default.createDirectory(atPath: lock, withIntermediateDirectories: false)
        #expect(throws: TamgaOfflineError.self) { try backend.withExclusiveAccess { 1 } }
    }

    @Test("waiting for a lock another holder keeps is bounded and ends in a backend error")
    func lockWaitIsBounded() throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        var backend = try OfflineFileStateBackend(directory: dir)
        backend.lockTimeoutSeconds = 0.2
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let lock = dir + "/" + OfflineFileStateBackend.lockFileName
        let holder = open(lock, O_RDWR | O_CREAT, 0o600)
        #expect(holder >= 0)
        defer { close(holder) }
        #expect(flock(holder, LOCK_EX | LOCK_NB) == 0)
        let started = Date()
        #expect {
            try backend.withExclusiveAccess { 1 }
        } throws: { error in
            guard case TamgaOfflineError.stateBackend(let message) = error else { return false }
            return message.contains(lock)
        }
        #expect(Date().timeIntervalSince(started) < 5)
    }

    @Test("a FIFO at the state path is tampering and does not block the load")
    func fifo() throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let path = dir + "/" + OfflineFileStateBackend.fileName
        #expect(mkfifo(path, 0o600) == 0)
        let backend = try OfflineFileStateBackend(directory: dir)
        #expect(throws: TamgaOfflineError.stateTampered) { try backend.load() }
    }

    @Test("a file over 2 MiB is tampering and one of exactly 2 MiB is read")
    func sizeCap() throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        let backend = try OfflineFileStateBackend(directory: dir)
        try backend.store(Data(repeating: 1, count: OfflineFileStateBackend.maxFileBytes))
        #expect(try backend.load()?.count == OfflineFileStateBackend.maxFileBytes)
        try backend.store(Data(repeating: 1, count: OfflineFileStateBackend.maxFileBytes + 1))
        #expect(throws: TamgaOfflineError.stateTampered) { try backend.load() }
    }

    @Test("a failing directory sync does not turn a stored record into an error")
    func directorySyncIsBestEffort() throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        let called = Mutex(0)
        let backend = OfflineFileStateBackend(directory: dir) { _ in
            called.withLock { $0 += 1 }
            throw TamgaOfflineError.stateBackend("sync refused")
        }
        try backend.store(Data([5]))
        #expect(called.withLock { $0 } == 1)
        #expect(try backend.load() == Data([5]))
    }

    @Test("only this backend's own temporary files older than a minute are swept")
    func staleTempSweep() throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        let backend = try OfflineFileStateBackend(directory: dir)
        try backend.store(Data([1]))
        let old = dir + "/.state-aaaaaaaaaaaaaaaa.tmp"
        let fresh = dir + "/.state-bbbbbbbbbbbbbbbb.tmp"
        let foreign = dir + "/.other-cccccccccccccccc.tmp"
        let link = dir + "/.state-dddddddddddddddd.tmp"
        for path in [old, fresh, foreign] { try Data([0]).write(to: URL(fileURLWithPath: path)) }
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: old)
        let longAgo = Date(timeIntervalSinceNow: -120)
        try FileManager.default.setAttributes([.modificationDate: longAgo], ofItemAtPath: old)
        try FileManager.default.setAttributes([.modificationDate: longAgo], ofItemAtPath: foreign)

        try backend.store(Data([2]))
        #expect(!FileManager.default.fileExists(atPath: old))
        #expect(FileManager.default.fileExists(atPath: fresh))
        #expect(FileManager.default.fileExists(atPath: foreign))
        #expect((try? FileManager.default.destinationOfSymbolicLink(atPath: link)) == old)
        #expect(try backend.load() == Data([2]))
    }

    @Test("a temporary file left by an interrupted write does not affect the record")
    func interruptedWrite() throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        let backend = try OfflineFileStateBackend(directory: dir)
        try backend.store(Data([1]))
        try Data([9, 9, 9]).write(to: URL(fileURLWithPath: dir + "/.state-0123456789abcdef.tmp"))
        #expect(try backend.load() == Data([1]))
    }

    @Test("a record replaced by a concurrent store is never tampering")
    func concurrentReplaceIsNotTamper() async throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        let backend = try OfflineFileStateBackend(directory: dir)
        try backend.store(Data([0]))
        let done = Mutex(false)
        let writer = Task.detached {
            for value in 1...200 { try backend.store(Data([UInt8(value % 250)])) }
            done.withLock { $0 = true }
        }
        var reads = 0
        while !done.withLock({ $0 }) {
            let data = try #require(try backend.load())
            #expect(data.count == 1)
            reads += 1
        }
        try await writer.value
        #expect(reads > 0)
    }

    @Test("an unreadable directory path fails as a backend error, not as tampering")
    func notADirectory() throws {
        let dir = try scratch()
        defer { cleanup(dir) }
        try Data([1]).write(to: URL(fileURLWithPath: dir))
        let backend = try OfflineFileStateBackend(directory: dir + "/sub")
        #expect(try backend.load() == nil)
        #expect(throws: TamgaOfflineError.self) { try backend.store(Data([1])) }
    }
}

@Suite("Offline default state directory")
struct OfflineStateDirectoryTests {
    private let account = "01936f3e-0000-7000-8000-00000000a001"
    private let product = "01936f3e-0000-7000-8000-00000000d001"

    private func resolve(
        _ host: OfflineStateDirectory.Host, env: [String: String] = [:], home: String = "/home/u"
    ) throws -> String {
        try OfflineStateDirectory.resolve(
            host: host, environment: env, home: home, accountId: account, productId: product)
    }

    @Test("Linux uses an absolute XDG_DATA_HOME and otherwise ~/.local/share")
    func linux() throws {
        let tail = "tamga/\(account)/\(product)"
        #expect(try resolve(.linux, env: ["XDG_DATA_HOME": "/x/data/"]) == "/x/data/" + tail)
        #expect(try resolve(.linux, env: ["XDG_DATA_HOME": "relative"]) == "/home/u/.local/share/" + tail)
        #expect(try resolve(.linux, env: ["XDG_DATA_HOME": ""]) == "/home/u/.local/share/" + tail)
        #expect(try resolve(.linux, home: "/home/u/") == "/home/u/.local/share/" + tail)
    }

    @Test("macOS uses Application Support and ignores XDG_DATA_HOME")
    func macOS() throws {
        #expect(try resolve(.macOS, env: ["XDG_DATA_HOME": "/x"])
            == "/home/u/Library/Application Support/tamga/\(account)/\(product)")
    }

    @Test("other platforms have no default, and a missing home or a bad id is refused")
    func refusals() {
        #expect(throws: TamgaOfflineError.self) { try resolve(.other) }
        #expect(throws: TamgaOfflineError.self) { try resolve(.linux, home: "") }
        #expect(throws: TamgaOfflineError.self) { try resolve(.linux, home: "/") }
        #expect(throws: TamgaOfflineError.self) { try resolve(.macOS, home: "relative") }
        #expect(throws: TamgaOfflineError.self) {
            try OfflineStateDirectory.resolve(
                host: .linux, environment: [:], home: "/h", accountId: "nope", productId: product)
        }
    }

    @Test("the real default resolves on this host or refuses cleanly")
    func hostDefault() throws {
        #if os(macOS) || os(Linux)
        let path = try OfflineStateDirectory.default(accountId: account, productId: product)
        #expect(path.hasSuffix("tamga/\(account)/\(product)"))
        #else
        #expect(throws: TamgaOfflineError.self) {
            try OfflineStateDirectory.default(accountId: account, productId: product)
        }
        #endif
    }
}

@Suite("Offline recovery from a planted state path")
struct OfflineRecoveryTests {
    private let accountId = "01936f3e-0000-7000-8000-00000000a001"
    private let productId = "01936f3e-0000-7000-8000-00000000d001"

    private func activator(_ dir: String) throws -> OfflineActivator {
        try OfflineActivator(config: OfflineConfig(
            accountId: accountId, productId: productId, licenseKey: "KEY",
            fingerprint: OfflineFingerprint(custom: "fp"), trustedKeys: [TestMlDsaKey().signingKey],
            state: OfflineFileStateBackend(directory: dir)))
    }

    private func plant(_ kind: String, at path: String) throws {
        switch kind {
        case "symlink":
            try FileManager.default.createSymbolicLink(atPath: path, withDestinationPath: "/nonexistent-target")
        case "directory":
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: false)
        default:
            #expect(mkfifo(path, 0o600) == 0)
        }
    }

    @Test("an activation request recovers from a symlink at the state path")
    func symlinkRecovers() throws {
        let dir = NSTemporaryDirectory() + "tamga-recover-\(UUID().uuidString.lowercased())"
        defer { try? FileManager.default.removeItem(atPath: dir) }
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        try plant("symlink", at: dir + "/" + OfflineFileStateBackend.fileName)
        let activator = try activator(dir)
        #expect(throws: TamgaOfflineError.stateTampered) { try activator.status() }
        _ = try activator.createRequest(.activate)
        #expect(try activator.status().state == .pending)
    }

    @Test("a directory, a FIFO at the state path stay, are named, and activation fails")
    func nonRegularIsNeverDeleted() throws {
        for kind in ["directory", "fifo"] {
            let dir = NSTemporaryDirectory() + "tamga-recover-\(UUID().uuidString.lowercased())"
            defer { try? FileManager.default.removeItem(atPath: dir) }
            try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
            let path = dir + "/" + OfflineFileStateBackend.fileName
            try plant(kind, at: path)
            let activator = try activator(dir)
            #expect(throws: TamgaOfflineError.stateTampered) { try activator.status() }
            #expect {
                try activator.createRequest(.activate)
            } throws: { error in
                guard case TamgaOfflineError.stateBackend(let message) = error else { return false }
                return message.contains(path)
            }
            #expect(FileManager.default.fileExists(atPath: path), "\(kind) was deleted")
        }
    }
}
