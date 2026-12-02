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

@Suite("Linux reader: mountinfo is streamed")
struct LinuxMountinfoSizeTests {
    private static let filler: String = (0..<20_000).map {
        "\(1000 + $0) 28 0:\(100 + $0) / /mnt/volume-with-a-long-name-\($0) rw,relatime shared:\($0) - tmpfs tmpfs rw\n"
    }.joined()

    /// A 64 KiB cap once made another SDK silently fall from boot-disk-serial to permanent-mac on hosts
    /// with ~700 mounts. The root mount here comes after more than a megabyte of other mounts.
    @Test("the root mount is found after more than a megabyte of other mounts, and before them")
    func rootMountPastAnyCap() throws {
        let tree = try #require(LinuxTree.all.first { $0.name == "detect-all-sources-present" })
        let expected = try #require(tree.expect["boot-disk-serial"])
        #expect(Self.filler.utf8.count > 1_200_000)

        for placement in ["rootLast", "rootFirst"] {
            let root = try tree.materialise(
                under: FileManager.default.temporaryDirectory.appendingPathComponent("tamga-hw-big"))
            defer { try? FileManager.default.removeItem(at: root) }
            let file = root.appendingPathComponent("proc/self/mountinfo")
            let original = try String(contentsOf: file, encoding: .utf8)
            let combined = placement == "rootLast" ? Self.filler + original : original + Self.filler
            try Data(combined.utf8).write(to: file)

            let result = LinuxFileReader(root: root.path).read(.bootDiskSerial)
            #expect(expected.matches(result), "\(placement): got \(result.summary)")
        }
    }
}

@Suite("Registry property values")
struct RegistryPropertyTests {
    private let secret = "C02-SECRET-SERIAL"

    @Test("only a clean string is a value; NUL, non-text and non-ASCII are missing, never truncated")
    func registryProperty() {
        let missing = HardwareRead.failure(.missing)
        struct Case {
            let name: String
            let property: Any?
            let expected: HardwareRead
        }
        let cases: [Case] = [
            Case(name: "a clean serial", property: "C02XQ0FQJGH5", expected: .success("C02XQ0FQJGH5")),
            Case(name: "embedded NUL is not cut at the NUL", property: "C02\u{0}SECRET", expected: missing),
            Case(name: "NUL only", property: "\u{0}", expected: missing),
            Case(name: "replacement character from invalid text", property: "C02\u{FFFD}SECRET", expected: missing),
            Case(name: "non-ASCII letter", property: "C02\u{E9}SECRET", expected: missing),
            Case(name: "control character", property: "C02\u{7}SECRET", expected: missing),
            Case(name: "empty", property: "", expected: missing),
            Case(name: "whitespace only", property: " \t ", expected: missing),
            Case(name: "data, not a string", property: Data([0x41, 0x42]), expected: missing),
            Case(name: "a number", property: 7, expected: missing),
            Case(name: "nothing", property: nil, expected: missing)
        ]
        for vector in cases {
            let result = HardwareFallback.registryProperty(vector.property, normalise: HardwareFallback.serial)
            #expect(result == vector.expected, "\(vector.name)")
        }
    }

    @Test("a registry UUID with trailing text is refused, and a placeholder is a placeholder")
    func registryUUID() {
        let uuid = HardwareFallback.registryProperty(
            "4C4C4544-0042-3510-8039-B7C04F594D32", normalise: HardwareFallback.uuidText)
        let trailing = HardwareFallback.registryProperty(
            "4C4C4544-0042-3510-8039-B7C04F594D32\u{0}x", normalise: HardwareFallback.uuidText)
        let filler = HardwareFallback.registryProperty(
            "00000000-0000-0000-0000-000000000000", normalise: HardwareFallback.uuidText)

        #expect(uuid == .success("4c4c4544-0042-3510-8039-b7c04f594d32"))
        #expect(trailing == .failure(.missing))
        #expect(filler == .failure(.placeholder))
    }

    @Test("a failing macOS-style read never puts the raw value into a result, an error or its text")
    func redactionOnFailurePaths() {
        let reads: [HardwareRead] = [
            HardwareFallback.registryProperty("\(secret)\u{0}tail", normalise: HardwareFallback.serial),
            HardwareFallback.registryProperty("\(secret)\u{E9}", normalise: HardwareFallback.serial),
            HardwareFallback.registryProperty(Data(secret.utf8), normalise: HardwareFallback.serial),
            HardwareFallback.registryProperty("none", normalise: HardwareFallback.serial)
        ]
        for read in reads {
            guard case .failure = read else {
                Issue.record("expected a failure")
                continue
            }
            #expect(!String(describing: read).contains("SECRET"))
        }

        struct SecretReader: HardwareSourceReading {
            let raw: String
            func read(_ source: FingerprintSource) -> HardwareRead {
                HardwareFallback.registryProperty(raw, normalise: HardwareFallback.serial)
            }
        }
        let detector = HardwareFingerprintDetector(
            namespace: testNamespace, platform: .macos, reader: SecretReader(raw: "\(secret)\u{0}"))
        let failure = #expect(throws: HardwareFingerprintError.self) { try detector.detect() }
        let texts = [String(describing: failure as Any), failure?.description ?? "", failure?.errorDescription ?? "",
                     String(reflecting: failure as Any)]
        #expect(texts.allSatisfy { !$0.contains("SECRET") })
    }
}

@Suite("Linux reader: input guards")
struct LinuxInputGuardTests {
    private static let namespaceBase = FileManager.default.temporaryDirectory.appendingPathComponent("tamga-hw-guard")

    private func tree(_ name: String) throws -> LinuxTree {
        try #require(LinuxTree.all.first { $0.name == name })
    }

    private func overwrite(_ root: URL, _ path: String, with text: String) throws {
        let url = root.appendingPathComponent(path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: url)
    }

    /// mountinfo escapes only space, tab, newline and backslash, so a no-break space or any other
    /// Unicode whitespace in a path is ordinary text and must not split a field. Fields split on 0x20 only.
    @Test("a Unicode space inside a mountinfo path does not hide the root line",
          arguments: ["\u{A0}", "\u{2003}", "\u{85}", "\u{2028}", "\u{3000}"])
    func unicodeWhitespaceInMountinfo(_ space: String) throws {
        let tree = try tree("detect-all-sources-present")
        let expected = try #require(tree.expect["boot-disk-serial"])
        let root = try tree.materialise(under: Self.namespaceBase)
        defer { try? FileManager.default.removeItem(at: root) }
        try overwrite(root, "proc/self/mountinfo", with: "36 35 8:1 /a\(space)b / rw - ext4 /dev/sda1 rw\n")

        let result = LinuxFileReader(root: root.path).read(.bootDiskSerial)

        #expect(expected.matches(result), "got \(result.summary)")
    }

    @Test("a malformed maj:min in mountinfo is missing and is never turned into a path",
          arguments: ["8:1/../x", "8:", ":1", "a:b", "8:1:2", "../..:1", "8 :1", "-1:0", "8:1\u{A0}"])
    func malformedDeviceNumber(_ number: String) throws {
        let tree = try tree("detect-all-sources-present")
        let root = try tree.materialise(under: Self.namespaceBase)
        defer { try? FileManager.default.removeItem(at: root) }
        try overwrite(root, "proc/self/mountinfo", with: "36 35 \(number) / / rw - ext4 /dev/sda1 rw\n")

        #expect(LinuxFileReader(root: root.path).read(.bootDiskSerial) == .failure(.missing))
    }

    @Test("a disk's dev file that holds a path is ignored, so no udev file outside run/udev/data is read")
    func traversalInDiskDevFile() throws {
        let tree = try tree("disk-nvme-no-udev")
        let expected = try #require(tree.expect["boot-disk-serial"])
        let root = try tree.materialise(under: Self.namespaceBase)
        defer { try? FileManager.default.removeItem(at: root) }
        // `b0/../../x` would resolve to run/udev/x if the number were not validated.
        try FileManager.default.createDirectory(
            at: root.appendingPathComponent("run/udev/data/b0"), withIntermediateDirectories: true)
        try overwrite(root, "run/udev/x", with: "E:ID_SERIAL_SHORT=EVIL-SERIAL\n")
        let dev = try #require(try diskDevFile(in: root))
        try Data("0/../../x\n".utf8).write(to: dev)

        let result = LinuxFileReader(root: root.path).read(.bootDiskSerial)

        #expect(expected.matches(result), "got \(result.summary)")
    }

    /// The physical disk's `dev` file: the nvme0n1 directory of the fixture.
    private func diskDevFile(in root: URL) throws -> URL? {
        let enumerator = FileManager.default.enumerator(atPath: root.path)
        while let path = enumerator?.nextObject() as? String {
            if path.hasSuffix("nvme/nvme0/nvme0n1/dev") { return root.appendingPathComponent(path) }
        }
        return nil
    }

    @Test("an unreadable udev file counts as unusable and falls through to the NVMe serial")
    func unreadableUdevFallsThroughToNVMe() throws {
        let tree = try tree("disk-nvme-no-udev")
        let expected = try #require(tree.expect["boot-disk-serial"])
        let root = try tree.materialise(under: Self.namespaceBase)
        defer { try? FileManager.default.removeItem(at: root) }
        let udev = root.appendingPathComponent("run/udev/data/b259:0")
        try FileManager.default.createDirectory(at: udev.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("E:ID_SERIAL_SHORT=FROM-UDEV\n".utf8).write(to: udev)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: udev.path)
        guard geteuid() != 0 else { return }

        let result = LinuxFileReader(root: root.path).read(.bootDiskSerial)

        #expect(expected.matches(result), "got \(result.summary)")
    }

    @Test("nothing usable after an unreadable udev file reports its permission-denied")
    func unreadableUdevReasonSurfaces() throws {
        let tree = try tree("disk-nvme-neither")
        let root = try tree.materialise(under: Self.namespaceBase)
        defer { try? FileManager.default.removeItem(at: root) }
        let udev = root.appendingPathComponent("run/udev/data/b259:0")
        try FileManager.default.createDirectory(at: udev.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("E:ID_SERIAL_SHORT=X\n".utf8).write(to: udev)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: udev.path)
        guard geteuid() != 0 else { return }

        #expect(LinuxFileReader(root: root.path).read(.bootDiskSerial) == .failure(.permissionDenied))
    }
}
