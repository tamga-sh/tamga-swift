import Foundation

extension CreateMachineOptions {
    /// Options for activating a machine with a detected hardware fingerprint.
    ///
    /// Writes `metadata.fingerprint = {scheme, source, strength}` so the server
    /// can see how the fingerprint was derived. Every other metadata key passes
    /// through unchanged.
    ///
    /// - Throws: `HardwareFingerprintMetadataError.reservedKey` if `metadata`
    ///   already holds the reserved `fingerprint` key.
    public init(
        hardwareFingerprint: HardwareFingerprint,
        licenseId: String,
        name: String? = nil,
        ip: String? = nil,
        hostname: String? = nil,
        platform: String? = nil,
        cores: Int? = nil,
        memory: Int64? = nil,
        disk: Int64? = nil,
        metadata: [String: JSONValue]? = nil
    ) throws {
        self.init(
            fingerprint: hardwareFingerprint.value, licenseId: licenseId, name: name, ip: ip,
            hostname: hostname, platform: platform, cores: cores, memory: memory, disk: disk,
            metadata: try HardwareFingerprintMetadata.merging(
                HardwareFingerprintMetadata.hardware(hardwareFingerprint), into: metadata))
    }

    /// Options for activating a machine with a vendor-chosen ("custom") fingerprint,
    /// for example one built with `TamgaFingerprint.compute`.
    ///
    /// Writes `metadata.fingerprint = {scheme: "custom"}`. The plain
    /// `init(fingerprint:licenseId:...)` writes no such marker.
    ///
    /// - Throws: `HardwareFingerprintMetadataError.reservedKey` if `metadata`
    ///   already holds the reserved `fingerprint` key.
    public init(
        customFingerprint: String,
        licenseId: String,
        name: String? = nil,
        ip: String? = nil,
        hostname: String? = nil,
        platform: String? = nil,
        cores: Int? = nil,
        memory: Int64? = nil,
        disk: Int64? = nil,
        metadata: [String: JSONValue]? = nil
    ) throws {
        self.init(
            fingerprint: customFingerprint, licenseId: licenseId, name: name, ip: ip,
            hostname: hostname, platform: platform, cores: cores, memory: memory, disk: disk,
            metadata: try HardwareFingerprintMetadata.merging(
                HardwareFingerprintMetadata.custom(), into: metadata))
    }
}
