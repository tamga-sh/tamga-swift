import Foundation

/// The Linux reader: plain file reads under one injectable root (contract section 3.3).
///
/// `root` is a prefix for `/sys`, `/run`, `/proc`, `/etc` and `/var`; it is
/// empty on a real machine and a fixture directory in tests. The type is not
/// gated on `os(Linux)`, so the same code runs against fixture trees on macOS
/// CI and on a developer's laptop. Only `PlatformReader` is platform-specific.
/// Nothing here spawns a process or reaches the network.
///
/// Reads never depend on privilege: the SMBIOS sources are tried only when the
/// caller pins them, so a root run and a user run agree.
struct LinuxFileReader: HardwareSourceReading {
    let root: String
    private let faults: HardwareFileFaults?

    /// - Parameter faults: a test seam that fails chosen reads with an errno (see `HardwareFileFaults`).
    init(root: String = "", faults: HardwareFileFaults? = nil) {
        self.root = root
        self.faults = faults
    }

    func read(_ source: FingerprintSource) -> HardwareRead {
        switch source {
        case .bootDiskSerial: return readBootDiskSerial()
        case .permanentMAC: return readPermanentMAC()
        case .smbiosSystemUUID: return readUUID("/sys/class/dmi/id/product_uuid")
        case .smbiosSerial:
            return HardwareFallback.resolve(["product_serial", "board_serial"].map {
                HardwareFileIO.candidate(
                    path("/sys/class/dmi/id/\($0)"), faults: faults, normalise: HardwareFallback.serial)
            })
        case .osMachineID:
            return HardwareFallback.resolve(["/etc/machine-id", "/var/lib/dbus/machine-id"].map {
                HardwareFileIO.candidate(path($0), faults: faults, normalise: HardwareFallback.machineID)
            })
        case .platformUUID: return .failure(.notOnThisPlatform)
        }
    }

    private func path(_ absolute: String) -> String { root + absolute }

    private func readUUID(_ absolute: String) -> HardwareRead {
        switch HardwareFileIO.readBytes(path(absolute), faults: faults) {
        case .success(let bytes): return HardwareFallback.uuidText(bytes)
        case .failure(let reason): return .failure(reason)
        }
    }

    // MARK: - boot-disk-serial

    /// More hops than any real stack has; a symlink loop must not spin forever.
    private static let maxChainSteps = 32

    private func readBootDiskSerial() -> HardwareRead {
        let number: String
        switch rootDeviceNumber() {
        case .success(let value): number = value
        case .failure(let reason): return .failure(reason)
        }
        let disk: String
        switch physicalDisk(forDeviceNumber: number) {
        case .success(let value): disk = value
        case .failure(let reason): return .failure(reason)
        }
        return HardwareFallback.resolve(udevCandidates(ofDisk: disk) + [nvmeCandidate(ofDisk: disk)])
    }

    /// `maj:min`: field 3 of the last mountinfo line whose field 5 is exactly `/`.
    private func rootDeviceNumber() -> Result<String, HardwareUnavailableReason> {
        var found: [UInt8]?
        // Streamed, never size-capped: see `HardwareFileIO.forEachLine`.
        let failure = HardwareFileIO.forEachLine(path("/proc/self/mountinfo"), faults: faults) { line in
            let fields = line.split(separator: 0x20, omittingEmptySubsequences: true)
            if fields.count >= 5, Array(fields[4]) == [UInt8(ascii: "/")] { found = Array(fields[2]) }
        }
        if let failure { return .failure(failure) }
        guard let found, Self.isDeviceNumber(found) else { return .failure(.missing) }
        return .success(HardwareNormalise.ascii(found))
    }

    /// `<digits>:<digits>`. It becomes part of a path, so nothing else is let through.
    private static func isDeviceNumber(_ bytes: [UInt8]) -> Bool {
        let parts = bytes.split(separator: UInt8(ascii: ":"), omittingEmptySubsequences: false)
        return parts.count == 2 && parts.allSatisfy { !$0.isEmpty && $0.allSatisfy { (0x30...0x39).contains($0) } }
    }

    /// Follows partitions up to their disk and dm/md devices down to their first
    /// slave (bytewise), by marker and never by name, until a physical disk remains.
    private func physicalDisk(forDeviceNumber number: String) -> Result<String, HardwareUnavailableReason> {
        guard var current = HardwareFileIO.resolved(path("/sys/dev/block/\(number)")) else {
            return .failure(.missing)
        }
        for _ in 0...Self.maxChainSteps {
            if HardwareFileIO.exists(current + "/partition") {
                current = (current as NSString).deletingLastPathComponent
            } else if HardwareFileIO.isDirectory(current + "/dm") || HardwareFileIO.isDirectory(current + "/md") {
                guard let first = HardwareFileIO.sortedEntries(current + "/slaves")?.first,
                      let next = HardwareFileIO.resolved(current + "/slaves/" + first) else {
                    return .failure(.missing)
                }
                current = next
            } else {
                return .success(current)
            }
        }
        return .failure(.ioError(code: ELOOP))
    }

    /// `ID_SERIAL_SHORT`, then `ID_SCSI_SERIAL`, from `/run/udev/data/b<maj>:<min>`.
    private func udevCandidates(ofDisk disk: String) -> [HardwareCandidate] {
        let dev: [UInt8]
        switch HardwareFileIO.readBytes(disk + "/dev", faults: faults) {
        case .success(let bytes): dev = bytes
        case .failure(.missing): return []
        case .failure(let reason): return [.present(.failure(reason))]
        }
        let number = Array(HardwareNormalise.trim(dev))
        guard Self.isDeviceNumber(number) else { return [] }
        let file = path("/run/udev/data/b" + HardwareNormalise.ascii(number))
        switch HardwareFileIO.readBytes(file, faults: faults) {
        case .success(let bytes): return UdevText.candidates(in: bytes)
        case .failure(.missing): return []
        case .failure(let reason): return [.present(.failure(reason))]
        }
    }

    /// Only for a disk named exactly `nvme<N>n<M>`: `/sys/class/nvme/nvme<N>/serial`.
    /// Multipath names such as `nvme0c1n1` have no fallback, and the parent
    /// directory name is never used.
    private func nvmeCandidate(ofDisk disk: String) -> HardwareCandidate {
        let name = Array((disk as NSString).lastPathComponent.utf8)
        guard let controller = Self.nvmeController(name) else { return .absent }
        return HardwareFileIO.candidate(
            path("/sys/class/nvme/\(controller)/serial"), faults: faults, normalise: HardwareFallback.serial)
    }

    /// `nvme0n1` gives `nvme0`; anything else gives `nil`.
    static func nvmeController(_ name: [UInt8]) -> String? {
        let prefix = Array("nvme".utf8)
        guard name.starts(with: prefix) else { return nil }
        let rest = name.dropFirst(prefix.count)
        let parts = rest.split(separator: UInt8(ascii: "n"), omittingEmptySubsequences: false)
        guard parts.count == 2 else { return nil }
        let isDigits = { (part: ArraySlice<UInt8>) in !part.isEmpty && part.allSatisfy { (0x30...0x39).contains($0) } }
        guard isDigits(parts[0]), isDigits(parts[1]) else { return nil }
        return "nvme" + HardwareNormalise.ascii(parts[0])
    }

    // MARK: - permanent-mac

    private func readPermanentMAC() -> HardwareRead {
        guard let names = HardwareFileIO.sortedEntries(path("/sys/class/net")) else { return .failure(.missing) }
        for name in names where name != "lo" {
            if let mac = eligibleMAC(ofInterface: path("/sys/class/net/\(name)")) { return .success(mac) }
        }
        return .failure(.missing)
    }

    /// A candidate needs `addr_assign_type` equal to `0`, a `device` symlink, a
    /// `device/subsystem` symlink that does not end in `usb`, and a valid
    /// non-zero non-broadcast `address`. Any failing test skips the interface.
    private func eligibleMAC(ofInterface base: String) -> String? {
        guard case .success(let assign) = HardwareFileIO.readBytes(base + "/addr_assign_type", faults: faults),
              Array(HardwareNormalise.trim(assign)) == [UInt8(ascii: "0")],
              HardwareFileIO.linkTarget(base + "/device") != nil,
              let subsystem = HardwareFileIO.linkTarget(base + "/device/subsystem"),
              (subsystem as NSString).lastPathComponent != "usb",
              case .success(let address) = HardwareFileIO.readBytes(base + "/address", faults: faults),
              let mac = HardwareNormalise.macText(address),
              HardwareNormalise.isUsableMAC(mac) else { return nil }
        return mac
    }
}
