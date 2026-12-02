import Foundation

/// How a machine's fingerprint was produced. Decides what the SDK writes under
/// the reserved `metadata.fingerprint` key so the server can see it.
enum FingerprintOrigin: Equatable, Sendable {
    /// A vendor-chosen string, for example from `TamgaFingerprint.compute`.
    case custom
    /// Detected from the machine by `HardwareFingerprintDetector`.
    case hardware(FingerprintSource)

    /// `{"scheme": "custom"}` or `{"scheme": "tamga-hw-v1", "source": ..., "strength": ...}`.
    var metadataEntry: JSONValue {
        switch self {
        case .custom:
            return .object(["scheme": .string("custom")])
        case .hardware(let source):
            return .object([
                "scheme": .string(HardwareFingerprint.scheme),
                "source": .string(source.label),
                "strength": .string(source.strength.rawValue)
            ])
        }
    }
}

/// The reserved `metadata.fingerprint` key: what the SDK writes on activation
/// so the server can see how a fingerprint was derived.
///
/// The key is reserved. A caller whose own metadata already holds it (exact,
/// case-sensitive, any value, `null` included) is refused with
/// `HardwareFingerprintMetadataError.reservedKey` rather than overwritten or
/// silently dropped. Every other key, nested `fingerprint` keys and
/// `Fingerprint` among them, passes through unchanged.
enum HardwareFingerprintMetadata {
    static let key = "fingerprint"

    /// Merges `entry` under the reserved key into the caller's metadata.
    static func merging(
        _ entry: JSONValue, into metadata: [String: JSONValue]?
    ) throws -> [String: JSONValue] {
        var merged = metadata ?? [:]
        guard !merged.keys.contains(key) else { throw HardwareFingerprintMetadataError.reservedKey }
        merged[key] = entry
        return merged
    }
}

/// A usage error from the activation-metadata helper, raised before any request is sent.
public enum HardwareFingerprintMetadataError: Error, Equatable, Sendable, CustomStringConvertible {
    /// The caller's metadata already holds the reserved `fingerprint` key.
    case reservedKey

    public var description: String {
        "metadata key \"fingerprint\" is reserved for the SDK; move your value to another key"
    }
}
