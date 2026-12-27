import Foundation

extension CreateMachineOptions {
    /// Options for activating a machine with a detected hardware fingerprint.
    ///
    /// When the machine is created the SDK writes
    /// `metadata.fingerprint = {scheme, source, strength}` so the server can see
    /// how the fingerprint was derived. Every other metadata key passes through
    /// unchanged. Creating the machine throws
    /// `HardwareFingerprintMetadataError.reservedKey`, before any request is
    /// sent, if `metadata` already holds a top-level `fingerprint` key.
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
    ) {
        self.init(
            fingerprint: hardwareFingerprint.value, licenseId: licenseId, name: name, ip: ip,
            hostname: hostname, platform: platform, cores: cores, memory: memory, disk: disk,
            metadata: metadata)
        self.origin = .hardware(hardwareFingerprint.source, value: hardwareFingerprint.value)
    }
}

extension CreateMachineOptions {
    /// Options for activating a machine with an installation identity, for containers and other
    /// hosts without a meaningful hardware id.
    ///
    /// When the machine is created the SDK writes
    /// `metadata.fingerprint = {"scheme": "tamga-install-v1", "source": "installation-id"}`; the
    /// reserved-key rule of `init(hardwareFingerprint:licenseId:)` applies.
    public init(
        installationIdentity: InstallationIdentity,
        licenseId: String,
        name: String? = nil,
        ip: String? = nil,
        hostname: String? = nil,
        platform: String? = nil,
        cores: Int? = nil,
        memory: Int64? = nil,
        disk: Int64? = nil,
        metadata: [String: JSONValue]? = nil
    ) {
        self.init(
            fingerprint: installationIdentity.fingerprint, licenseId: licenseId, name: name, ip: ip,
            hostname: hostname, platform: platform, cores: cores, memory: memory, disk: disk,
            metadata: metadata)
        self.origin = .installation(value: installationIdentity.fingerprint)
    }
}
