import Foundation

/// Placeholder rejection (contract section 3.5): firmware filler such as
/// `To be filled by O.E.M.` is not an identity.
enum HardwarePlaceholder {
    static let uuids = [
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "03000200-0400-0500-0006-000700080009",
        "00020003-0004-0005-0006-000700080009"
    ]

    static let strings = [
        "none", "not specified", "not settable", "not applicable", "n/a",
        "default string", "to be filled by o.e.m.",
        "system serial number", "chassis serial number", "base board serial number",
        "0", "123456789", "0123456789"
    ]

    /// Takes an already-normalised value. The whole value is compared, ASCII
    /// case-insensitively; there is no substring or punctuation tolerance.
    static func isPlaceholder(_ value: String) -> Bool {
        let folded = HardwareNormalise.ascii(value.utf8.map { (0x41...0x5A).contains($0) ? $0 + 0x20 : $0 })
        if uuids.contains(folded) || strings.contains(folded) { return true }
        // One repeated character, case-sensitive; a single character counts.
        let bytes = Array(value.utf8)
        guard let first = bytes.first else { return false }
        return bytes.allSatisfy { $0 == first }
    }
}
