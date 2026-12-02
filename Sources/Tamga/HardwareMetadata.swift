import Foundation

/// The reserved `metadata.fingerprint` key: what the SDK writes on activation
/// so the server can see how a fingerprint was derived.
///
/// The key is reserved. A caller whose own metadata already holds it is
/// refused with `HardwareFingerprintMetadataError.reservedKey` rather than
/// overwritten or silently dropped. Every other key passes through unchanged.
enum HardwareFingerprintMetadata {
    static let key = "fingerprint"

    /// `{"scheme": "tamga-hw-v1", "source": ..., "strength": ...}`
    static func hardware(_ fingerprint: HardwareFingerprint) -> JSONValue {
        .object([
            "scheme": .string(HardwareFingerprint.scheme),
            "source": .string(fingerprint.source.label),
            "strength": .string(fingerprint.strength.rawValue)
        ])
    }

    /// `{"scheme": "custom"}`: a vendor-chosen fingerprint.
    static func custom() -> JSONValue {
        .object(["scheme": .string("custom")])
    }

    /// Merges `entry` under the reserved key into the caller's metadata.
    static func merging(
        _ entry: JSONValue, into metadata: [String: JSONValue]?
    ) throws -> [String: JSONValue] {
        var merged = metadata ?? [:]
        guard merged[key] == nil else { throw HardwareFingerprintMetadataError.reservedKey }
        merged[key] = entry
        return merged
    }
}

/// A usage error from the activation-metadata helper.
public enum HardwareFingerprintMetadataError: Error, Equatable, Sendable, CustomStringConvertible {
    /// The caller's metadata already holds the reserved `fingerprint` key.
    case reservedKey

    public var description: String {
        "metadata key \"fingerprint\" is reserved for the SDK; move your value to another key"
    }
}
