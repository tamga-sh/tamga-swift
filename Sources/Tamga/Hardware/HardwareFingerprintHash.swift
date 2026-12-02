import Foundation

/// The hash step of a hardware fingerprint: the existing v1 `compute` over
/// four labelled components. No new hashing code.
enum HardwareFingerprintHash {
    /// A lowercase hyphenated UUID, `8-4-4-4-12`.
    static func isValidNamespace(_ namespace: String) -> Bool {
        let groups = namespace.utf8.split(separator: UInt8(ascii: "-"), omittingEmptySubsequences: false)
        guard groups.map(\.count) == [8, 4, 4, 4, 12] else { return false }
        return namespace.utf8.allSatisfy { byte in
            byte == UInt8(ascii: "-") || (0x30...0x39).contains(byte) || (0x61...0x66).contains(byte)
        }
    }

    /// `compute([scheme, ns, source, value])`, or `nil` if `compute` refuses the value.
    static func compute(namespace: String, source: FingerprintSource, value: String) -> String? {
        try? TamgaFingerprint.compute([
            .init(label: "scheme", value: HardwareFingerprint.scheme),
            .init(label: "ns", value: namespace),
            .init(label: "source", value: source.label),
            .init(label: "value", value: value)
        ])
    }
}
