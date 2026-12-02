import Foundation

/// The platforms the contract describes, each with its default source order
/// and the sources it implements (contract section 3.2).
///
/// The kind is a value so the detector's order and platform rules can be run
/// against any platform with a mocked reader. `current` is the one this build runs on.
enum HardwarePlatformKind: String, CaseIterable, Sendable {
    case windows, macos, linux, ios, android, other

    /// The first usable source wins. `os-machine-id` is tried only with the opt-in.
    var defaultOrder: [FingerprintSource] {
        switch self {
        case .windows: return [.smbiosSystemUUID, .smbiosSerial, .bootDiskSerial, .permanentMAC, .osMachineID]
        case .macos: return [.platformUUID, .smbiosSerial, .osMachineID]
        case .linux: return [.bootDiskSerial, .permanentMAC, .osMachineID]
        case .ios, .android: return [.osMachineID]
        case .other: return []
        }
    }

    /// A source outside this set is `not-on-this-platform` and is never read.
    var implemented: Set<FingerprintSource> {
        switch self {
        case .windows: return [.smbiosSystemUUID, .smbiosSerial, .bootDiskSerial, .permanentMAC, .osMachineID]
        case .macos: return [.platformUUID, .smbiosSerial]
        case .linux: return [.bootDiskSerial, .permanentMAC, .smbiosSystemUUID, .smbiosSerial, .osMachineID]
        case .ios, .android: return [.osMachineID]
        case .other: return []
        }
    }

    #if os(macOS)
    static let current = HardwarePlatformKind.macos
    #elseif os(Linux)
    static let current = HardwarePlatformKind.linux
    #elseif os(iOS)
    static let current = HardwarePlatformKind.ios
    #else
    static let current = HardwarePlatformKind.other
    #endif
}
