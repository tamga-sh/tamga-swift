import Foundation
import Testing

@testable import Tamga

#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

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

    @Test("a regular file failing to open with ENXIO, ENODEV or EOPNOTSUPP is a backend error, never tampering")
    func regularFileFailingToOpenIsNeverTampering() throws {
        let dir = NSTemporaryDirectory() + "tamga-flaky-\(UUID().uuidString.lowercased())"
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let real = try activator(dir)
        _ = try real.createRequest(.activate)
        let path = dir + "/" + OfflineFileStateBackend.fileName
        let before = try Data(contentsOf: URL(fileURLWithPath: path))

        for code in [ENXIO, ENODEV, EOPNOTSUPP] {
            let flaky = OfflineFileStateBackend(
                directory: dir, syncDirectory: { _ in },
                openRecord: { _ in
                    errno = code
                    return -1
                })
            let activator = try OfflineActivator(config: OfflineConfig(
                accountId: accountId, productId: productId, licenseKey: "KEY",
                fingerprint: OfflineFingerprint(custom: "fp"), trustedKeys: [TestMlDsaKey().signingKey],
                state: flaky))
            #expect {
                try activator.status()
            } throws: { error in
                guard case TamgaOfflineError.stateBackend = error else { return false }
                return true
            }
            // The A1 recovery overwrites the state, so it must not start for a file that is fine.
            #expect(throws: TamgaOfflineError.self) { try activator.createRequest(.activate) }
            #expect(try Data(contentsOf: URL(fileURLWithPath: path)) == before, "errno \(code)")
        }
    }
}
