import Foundation

/// How `TamgaClient.detectFingerprint(_:)` should detect.
public struct HardwareFingerprintOptions: Equatable, Sendable {
    /// The namespace UUID. `nil` uses the client's account id, which must then
    /// itself be a UUID; a client configured with an account slug passes the
    /// UUID here.
    public var namespace: String?
    /// Pins the sources to try, replacing the platform default order. `nil` keeps the default.
    public var sources: [FingerprintSource]?
    /// Accepts OS-install ids. Off by default because a disk image carries them to a clone.
    public var allowOsInstallIds: Bool

    /// Creates options.
    public init(namespace: String? = nil, sources: [FingerprintSource]? = nil, allowOsInstallIds: Bool = false) {
        self.namespace = namespace
        self.sources = sources
        self.allowOsInstallIds = allowOsInstallIds
    }
}

extension TamgaClient {
    /// Reads this machine's hardware fingerprint, namespaced by the account.
    ///
    /// **Synchronous and blocking** (a few milliseconds of file reads or an
    /// IOKit call): call it off the main actor.
    ///
    /// - Throws: `HardwareFingerprintError.invalidNamespace` when neither
    ///   `options.namespace` nor the client's account id is a lowercase
    ///   hyphenated UUID; `.noUsableSource` when no source works.
    public func detectFingerprint(
        _ options: HardwareFingerprintOptions = HardwareFingerprintOptions()
    ) throws -> HardwareFingerprint {
        var detector = HardwareFingerprintDetector(namespace: options.namespace ?? transport.accountId)
            .allowOsInstallIds(options.allowOsInstallIds)
        if let sources = options.sources { detector = detector.sources(sources) }
        return try detector.detect()
    }
}
