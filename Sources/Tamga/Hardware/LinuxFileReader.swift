import Foundation

/// The Linux reader: plain file reads under an injectable root.
///
/// It is not gated on `os(Linux)`, so the same code runs against fixture trees
/// on macOS CI and on a developer's laptop. Only `PlatformReader` is
/// platform-specific. Nothing here spawns a process or reaches the network.
///
/// Reads never depend on privilege: the SMBIOS sources are tried only when the
/// caller pins them, so a root run and a user run agree.
struct LinuxFileReader: HardwareSourceReading {
    /// Prefix for every absolute path (`/proc`, `/sys`, `/run`, `/etc`, `/var`).
    let root: String

    init(root: String = "") {
        self.root = root
    }

    func read(_ source: FingerprintSource) -> HardwareRead {
        switch source {
        case .bootDiskSerial: return readBootDiskSerial()
        case .permanentMAC: return readPermanentMAC()
        case .smbiosSystemUUID: return readFile("/sys/class/dmi/id/product_uuid", as: .uuid)
        case .smbiosSerial: return readSMBIOSSerial()
        case .osMachineID: return readMachineID()
        case .platformUUID: return .failure(.notOnThisPlatform)
        }
    }

    private func path(_ absolute: String) -> String { root + absolute }

    private func readFile(_ absolute: String, as kind: HardwareValueKind) -> HardwareRead {
        switch HardwareFileIO.readText(path(absolute)) {
        case .success(let text): return HardwareNormalise.accept(text, as: kind)
        case .failure(let reason): return .failure(reason)
        }
    }

    // MARK: - smbios-serial, os-machine-id

    private func readSMBIOSSerial() -> HardwareRead {
        // PENDING-VECTORS: which reason wins when both files fail is for the vectors to say.
        let product = readFile("/sys/class/dmi/id/product_serial", as: .serial)
        if case .success = product { return product }
        let board = readFile("/sys/class/dmi/id/board_serial", as: .serial)
        if case .success = board { return board }
        return product
    }

    private func readMachineID() -> HardwareRead {
        let primary = readFile("/etc/machine-id", as: .machineID)
        if case .success = primary { return primary }
        let fallback = readFile("/var/lib/dbus/machine-id", as: .machineID)
        if case .success = fallback { return fallback }
        return primary
    }

    // MARK: - boot-disk-serial

    private func readBootDiskSerial() -> HardwareRead {
        let device: String
        switch rootDeviceNumber() {
        case .success(let value): device = value
        case .failure(let reason): return .failure(reason)
        }
        guard let disk = physicalDisk(forDeviceNumber: device) else { return .failure(.missing) }
        return serial(ofDisk: disk)
    }

    /// `maj:min` of the filesystem mounted at `/`.
    private func rootDeviceNumber() -> Result<String, HardwareUnavailableReason> {
        switch HardwareFileIO.readText(path("/proc/self/mountinfo")) {
        case .failure(let reason): return .failure(reason)
        case .success(let text):
            var found: String?
            for line in text.split(separator: "\n") {
                let fields = line.split(separator: " ", omittingEmptySubsequences: true)
                // PENDING-VECTORS: an overmounted `/` appears twice; the last line is the visible one.
                if fields.count > 4, fields[4] == "/" { found = String(fields[2]) }
            }
            return found.map { .success($0) } ?? .failure(.missing)
        }
    }

    /// Follows partitions up to their disk and dm/md devices down to their
    /// first slave (bytewise) until a physical disk remains.
    private func physicalDisk(forDeviceNumber number: String) -> String? {
        var current = HardwareFileIO.resolved(path("/sys/dev/block/\(number)"))
        guard HardwareFileIO.exists(current) else { return nil }
        // A bound on the walk: real stacks are a handful deep, and a symlink
        // cycle in a hostile tree must not loop forever.
        for _ in 0..<16 {
            if HardwareFileIO.exists(current + "/partition") {
                current = (current as NSString).deletingLastPathComponent
                continue
            }
            guard case .success(let stacked) = HardwareFileIO.sortedEntries(current + "/slaves"),
                  let first = stacked.first else { return current }
            current = HardwareFileIO.resolved(current + "/slaves/" + first)
        }
        return nil
    }

    private func serial(ofDisk disk: String) -> HardwareRead {
        if case .success(let device) = HardwareFileIO.readText(disk + "/dev") {
            let number = device.trimmingCharacters(in: .whitespacesAndNewlines)
            if case .success(let udev) = HardwareFileIO.readText(path("/run/udev/data/b\(number)")),
               let serial = UdevText.serial(in: udev) {
                return HardwareNormalise.accept(serial, as: .serial)
            }
        }
        // PENDING-VECTORS: how the NVMe controller is located from the disk.
        let name = (disk as NSString).lastPathComponent
        guard let controller = Self.nvmeController(ofDisk: name) else { return .failure(.missing) }
        switch HardwareFileIO.readText(path("/sys/class/nvme/\(controller)/serial")) {
        case .success(let text): return HardwareNormalise.accept(text, as: .serial)
        case .failure(let reason): return .failure(reason)
        }
    }

    /// `nvme0n1` -> `nvme0`.
    static func nvmeController(ofDisk name: String) -> String? {
        guard name.hasPrefix("nvme"), let split = name.dropFirst(4).firstIndex(of: "n") else { return nil }
        return String(name[name.startIndex..<split])
    }

    // MARK: - permanent-mac

    private func readPermanentMAC() -> HardwareRead {
        guard case .success(let names) = HardwareFileIO.sortedEntries(path("/sys/class/net")) else {
            return .failure(.missing)
        }
        for name in names where name != "lo" {
            let base = path("/sys/class/net/\(name)")
            guard isPermanentPhysical(base) else { continue }
            guard case .success(let text) = HardwareFileIO.readText(base + "/address") else { continue }
            let mac = HardwareNormalise.accept(text, as: .mac)
            // PENDING-VECTORS: zero and broadcast addresses are excluded from the candidates.
            if case .success = mac { return mac }
        }
        return .failure(.missing)
    }

    /// `addr_assign_type == 0`, a `device` link, and a device subsystem other than `usb`.
    private func isPermanentPhysical(_ base: String) -> Bool {
        guard case .success(let assign) = HardwareFileIO.readText(base + "/addr_assign_type"),
              assign.trimmingCharacters(in: .whitespacesAndNewlines) == "0",
              HardwareFileIO.exists(base + "/device") else { return false }
        let subsystem = HardwareFileIO.resolved(base + "/device/subsystem")
        return (subsystem as NSString).lastPathComponent != "usb"
    }
}
