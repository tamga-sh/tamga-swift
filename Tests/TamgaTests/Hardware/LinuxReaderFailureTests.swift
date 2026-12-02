import Foundation
import Testing

@testable import Tamga

/// `EACCES` and I/O failures cannot come from the shared vectors (tests may run as root and a
/// manifest cannot hold them), so they are injected here with real files.
@Suite("Linux reader failure mapping")
struct LinuxReaderFailureTests {
    private func makeRoot() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("tamga-hw-fail-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    @Test("a file the process may not read is permission-denied")
    func unreadableFileIsPermissionDenied() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("sys/class/dmi/id/product_uuid")
        try FileManager.default.createDirectory(
            at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("4c4c4544-0042-3510-8039-b7c04f594d32\n".utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: file.path)
        // root reads anything, so the denial cannot be provoked there.
        guard geteuid() != 0 else { return }

        #expect(LinuxFileReader(root: root.path).read(.smbiosSystemUUID) == .failure(.permissionDenied))
    }

    @Test("a candidate that exists but cannot be read counts as unusable and falls through")
    func unreadableCandidateFallsThrough() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        // `/etc/machine-id` is a directory: it exists, and reading it fails with EISDIR.
        try FileManager.default.createDirectory(
            at: root.appendingPathComponent("etc/machine-id"), withIntermediateDirectories: true)
        let fallback = root.appendingPathComponent("var/lib/dbus/machine-id")
        try FileManager.default.createDirectory(
            at: fallback.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("ABCDEF0123456789\n".utf8).write(to: fallback)

        #expect(LinuxFileReader(root: root.path).read(.osMachineID) == .success("abcdef0123456789"))

        try FileManager.default.removeItem(at: fallback)
        guard case .failure(.ioError(let code)) = LinuxFileReader(root: root.path).read(.osMachineID) else {
            Issue.record("expected an io-error from the unreadable first candidate")
            return
        }
        #expect(code == EISDIR)
    }

    @Test("a file with no value at all is missing, and macOS-only sources are not on this platform")
    func missingAndNotOnThisPlatform() throws {
        let root = try makeRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let reader = LinuxFileReader(root: root.path)

        #expect(reader.read(.smbiosSystemUUID) == .failure(.missing))
        #expect(reader.read(.platformUUID) == .failure(.notOnThisPlatform))
    }

    @Test("nvme controller names follow nvme<N>n<M> exactly")
    func nvmeControllerNames() {
        #expect(LinuxFileReader.nvmeController(Array("nvme0n1".utf8)) == "nvme0")
        #expect(LinuxFileReader.nvmeController(Array("nvme12n34".utf8)) == "nvme12")
        for name in ["nvme0c1n1", "nvme0", "nvmen1", "sda", "nvme0n", "nvme0n1p1", "xnvme0n1"] {
            #expect(LinuxFileReader.nvmeController(Array(name.utf8)) == nil, "\(name)")
        }
    }
}
