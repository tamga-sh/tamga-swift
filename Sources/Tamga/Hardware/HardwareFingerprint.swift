import Foundation

/// A fingerprint read from the machine's hardware, with the source it came from.
///
/// Only the SHA-256 result is held. The raw serial, UUID or MAC the value was
/// derived from never leaves the reader, so nothing here can leak it: `value`
/// is the namespaced hash and `description` shows only the source and
/// strength.
public struct HardwareFingerprint: Hashable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    /// The scheme string hashed into every hardware fingerprint.
    public static let scheme = "tamga-hw-v1"

    /// The fingerprint to send as a machine's `fingerprint`: 64 lowercase hex characters.
    public let value: String
    /// Which source the value was read from.
    public let source: FingerprintSource
    /// How well that source resists casual cloning.
    public var strength: FingerprintStrength { source.strength }

    init(value: String, source: FingerprintSource) {
        self.value = value
        self.source = source
    }

    public var description: String {
        "HardwareFingerprint(source: \(source.label), strength: \(strength.rawValue))"
    }

    public var debugDescription: String { description }
}
