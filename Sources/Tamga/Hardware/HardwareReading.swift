import Foundation

/// The outcome of reading one source: the normalised, placeholder-gated value,
/// or the one reason it could not be used. A failure never carries a value.
typealias HardwareRead = Result<String, HardwareUnavailableReason>

/// Reads one fingerprint source from the machine.
///
/// Implementations return an already-normalised, placeholder-checked value.
/// They make no network calls and spawn no processes.
protocol HardwareSourceReading: Sendable {
    func read(_ source: FingerprintSource) -> HardwareRead
}

#if !os(macOS) && !os(Linux) && !os(iOS)
/// Platforms with no fingerprint source: every source is `not-on-this-platform`.
struct PlatformReader: HardwareSourceReading {
    func read(_ source: FingerprintSource) -> HardwareRead { .failure(.notOnThisPlatform) }
}
#endif
