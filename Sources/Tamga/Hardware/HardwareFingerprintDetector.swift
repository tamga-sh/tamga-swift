import Foundation

/// Detects a hardware fingerprint on the machine the process runs on.
///
/// ```swift
/// let fingerprint = try HardwareFingerprintDetector(namespace: accountUUID).detect()
/// let options = CreateMachineOptions(hardwareFingerprint: fingerprint, licenseId: licenseId)
/// ```
///
/// The fingerprint is namespaced by the Tamga **account UUID**: one vendor's
/// products on one machine agree, and different vendors get different values.
///
/// `detect()` is **synchronous and blocking**: it reads files or calls IOKit
/// and is typically fast (not benchmarked). Call it off the main actor (for example from
/// a detached task) so it never stalls the UI.
///
/// **iOS:** `identifierForVendor` is main-actor isolated, so off the main thread `detect()` blocks its
/// own thread while it reads it on the main queue. If the main thread is itself waiting for the thread
/// that called `detect()` (a semaphore or `DispatchQueue.main.sync` around it), that deadlocks. Never
/// wait for `detect()` from the main thread; called on the main thread it reads directly.
///
/// ## Default order
///
/// | Platform | Order (first usable source wins) |
/// |---|---|
/// | macOS | `platform-uuid`, `smbios-serial` |
/// | Linux | `boot-disk-serial`, `permanent-mac`, `os-machine-id`* |
/// | iOS | `os-machine-id`* |
///
/// \* Only with `allowOsInstallIds`. The default never depends on privilege,
/// so a root run and a user run give the same fingerprint; Linux uses the
/// SMBIOS UUID only when you pin it with `sources(_:)`.
public struct HardwareFingerprintDetector: Sendable {
    private let namespace: String
    private let pinnedSources: [FingerprintSource]?
    private let osInstallAllowed: Bool
    private let reader: any HardwareSourceReading
    private let platform: HardwarePlatformKind

    /// Creates a detector.
    ///
    /// - Parameter namespace: The Tamga account UUID, lowercase and hyphenated.
    ///   Anything else makes `detect()` throw `HardwareFingerprintError.invalidNamespace`.
    public init(namespace: String) {
        self.init(namespace: namespace, platform: .current, reader: PlatformReader())
    }

    init(namespace: String, platform: HardwarePlatformKind, reader: any HardwareSourceReading,
         pinnedSources: [FingerprintSource]? = nil, osInstallAllowed: Bool = false) {
        self.namespace = namespace
        self.platform = platform
        self.reader = reader
        self.pinnedSources = pinnedSources
        self.osInstallAllowed = osInstallAllowed
    }

    /// Replaces the default order: only the listed sources are tried, in the given order.
    ///
    /// This is how a root Linux service picks `smbios-system-uuid`, and how an
    /// app keeps using the source it saved at first activation.
    public func sources(_ sources: [FingerprintSource]) -> HardwareFingerprintDetector {
        HardwareFingerprintDetector(namespace: namespace, platform: platform, reader: reader,
                                    pinnedSources: sources, osInstallAllowed: osInstallAllowed)
    }

    /// Accepts OS-install ids (`os-machine-id`). Off by default because a disk
    /// image carries them to the clone.
    public func allowOsInstallIds(_ allowed: Bool = true) -> HardwareFingerprintDetector {
        HardwareFingerprintDetector(namespace: namespace, platform: platform, reader: reader,
                                    pinnedSources: pinnedSources, osInstallAllowed: allowed)
    }

    /// Reads the machine and returns the first usable source's fingerprint.
    ///
    /// - Throws: `HardwareFingerprintError.invalidNamespace`, then
    ///   `.invalidOptions` for a bad pin (both before anything is read), or
    ///   `.noUsableSource` listing every source tried with its reason. It never
    ///   falls back silently to a weaker source.
    public func detect() throws -> HardwareFingerprint {
        guard HardwareFingerprintHash.isValidNamespace(namespace) else {
            throw HardwareFingerprintError.invalidNamespace
        }

        try validatePin()

        var attempts: [HardwareFingerprintError.SourceFailure] = []
        for source in order {
            // A source the platform does not implement is reported, never read.
            guard platform.implemented.contains(source) else {
                attempts.append(.init(source: source, reason: .notOnThisPlatform))
                continue
            }
            switch reader.read(source) {
            case .success(let value):
                if let hash = HardwareFingerprintHash.compute(
                    namespace: namespace, source: source, value: value) {
                    return HardwareFingerprint(value: hash, source: source)
                }
                // The reader's value was refused by the hash rule (an embedded
                // control character), which is the same condition as `missing`.
                attempts.append(.init(source: source, reason: .missing))
            case .failure(let reason):
                attempts.append(.init(source: source, reason: reason))
            }
        }
        throw HardwareFingerprintError.noUsableSource(attempts: attempts)
    }

    /// A bad pin is an options error, never a per-source reason, and is
    /// raised before any read.
    private func validatePin() throws {
        guard let pinned = pinnedSources else { return }
        guard !pinned.isEmpty else { throw HardwareFingerprintError.invalidOptions(.emptyPin) }
        var seen = Set<FingerprintSource>()
        for source in pinned where !seen.insert(source).inserted {
            throw HardwareFingerprintError.invalidOptions(.duplicateSource(source))
        }
        if pinned.contains(.osMachineID), !osInstallAllowed {
            throw HardwareFingerprintError.invalidOptions(.osInstallIdNotAllowed)
        }
    }

    /// A pin is tried exactly as given. Only the default order drops
    /// `os-machine-id` when it is not allowed.
    private var order: [FingerprintSource] {
        if let pinnedSources { return pinnedSources }
        let order = platform.defaultOrder
        return osInstallAllowed ? order : order.filter { $0 != .osMachineID }
    }
}
