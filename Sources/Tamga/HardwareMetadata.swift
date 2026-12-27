import Foundation

/// How a machine's fingerprint was produced. Decides what the SDK writes under
/// the reserved `metadata.fingerprint` key so the server can see it.
///
/// A detected origin is bound to the value it was made for. `CreateMachineOptions.fingerprint`
/// is a public `var`, so options built from a detected fingerprint can later be given another
/// string; claiming hardware provenance for that string would be wrong and, for a caller who
/// edits it on purpose, forgeable. The claim holds only while the value still matches.
enum FingerprintOrigin: Equatable, Sendable {
    /// A vendor-chosen string, for example from `TamgaFingerprint.compute`.
    case custom
    /// Detected from the machine by `HardwareFingerprintDetector`, for exactly this value.
    case hardware(FingerprintSource, value: String)
    /// Derived from an `InstallationIdentity`, for exactly this value.
    case installation(value: String)

    /// `{"scheme": "custom"}` or `{"scheme": "tamga-hw-v1", "source": ..., "strength": ...}`, for
    /// the fingerprint string that is actually being sent.
    func metadataEntry(forFingerprint fingerprint: String) -> JSONValue {
        switch self {
        case .hardware(let source, let value) where value == fingerprint:
            return .object([
                "scheme": .string(HardwareFingerprint.scheme),
                "source": .string(source.label),
                "strength": .string(source.strength.rawValue)
            ])
        case .installation(let value) where value == fingerprint:
            return .object([
                "scheme": .string(InstallationIdentity.scheme),
                "source": .string(InstallationIdentity.source)
            ])
        default:
            return .object(["scheme": .string("custom")])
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
