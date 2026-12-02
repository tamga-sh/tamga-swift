import Foundation

/// The outcome of reading one source: the normalised value, or the one reason
/// it could not be used. Reasons are the wire strings of
/// `HardwareUnavailableReason`; a failure never carries a value.
typealias HardwareRead = Result<String, HardwareUnavailableReason>

/// Reads one fingerprint source from the machine.
///
/// Implementations return an already-normalised, placeholder-checked value.
/// They make no network calls and spawn no processes.
protocol HardwareSourceReading: Sendable {
    func read(_ source: FingerprintSource) -> HardwareRead
}

/// The default source order for the platform this build runs on (the contract's
/// "Default order and pinning" table). `os-machine-id` is listed last where the
/// platform has one and is dropped unless the caller opts in.
enum HardwarePlatform {
    #if os(macOS)
    static let defaultOrder: [FingerprintSource] = [.platformUUID, .smbiosSerial]
    #elseif os(Linux)
    static let defaultOrder: [FingerprintSource] = [.bootDiskSerial, .permanentMAC, .osMachineID]
    #elseif os(iOS)
    static let defaultOrder: [FingerprintSource] = [.osMachineID]
    #else
    static let defaultOrder: [FingerprintSource] = FingerprintSource.allCases
    #endif

    /// The reader for this platform.
    static var reader: any HardwareSourceReading { PlatformReader() }
}

#if !os(macOS) && !os(Linux) && !os(iOS)
/// Platforms with no fingerprint source: every source is `not-on-this-platform`.
struct PlatformReader: HardwareSourceReading {
    func read(_ source: FingerprintSource) -> HardwareRead { .failure(.notOnThisPlatform) }
}
#endif
