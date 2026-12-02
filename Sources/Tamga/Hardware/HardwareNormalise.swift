import Foundation

/// The text rules of the contract (section 3.4): ASCII-only and byte-based.
///
/// Nothing here uses `trimmingCharacters`, `lowercased()` or a regular
/// expression, which are Unicode- and locale-aware (a Turkish locale lowercases
/// `I` to a dotless `i`). Inputs are raw bytes, because a value is judged byte
/// by byte: invalid UTF-8 in a serial is `missing`, not an error elsewhere in
/// the file. `nil` always means `missing`.
enum HardwareNormalise {
    /// Space, tab, LF, VT, FF, CR.
    private static func isWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || (0x09...0x0D).contains(byte)
    }

    static func trim(_ bytes: [UInt8]) -> ArraySlice<UInt8> {
        guard let first = bytes.firstIndex(where: { !isWhitespace($0) }),
              let last = bytes.lastIndex(where: { !isWhitespace($0) }) else { return [] }
        return bytes[first...last]
    }

    private static func isHexDigit(_ byte: UInt8) -> Bool {
        (0x30...0x39).contains(byte) || (0x41...0x46).contains(byte) || (0x61...0x66).contains(byte)
    }

    private static func lowercased(_ byte: UInt8) -> UInt8 {
        (0x41...0x5A).contains(byte) ? byte + 0x20 : byte
    }

    /// Bytes known to be ASCII, as a `String`.
    static func ascii(_ bytes: some Sequence<UInt8>) -> String {
        String(String.UnicodeScalarView(bytes.map { Unicode.Scalar($0) }))
    }

    /// A serial: trimmed, not empty, every byte `0x20`-`0x7E`, case kept.
    static func serial(_ bytes: [UInt8]) -> String? {
        let trimmed = trim(bytes)
        guard !trimmed.isEmpty, trimmed.allSatisfy({ (0x20...0x7E).contains($0) }) else { return nil }
        return ascii(trimmed)
    }

    /// A machine-id or GUID: as a serial, then lowercased with an ASCII-only fold. Format is not validated.
    static func machineID(_ bytes: [UInt8]) -> String? {
        serial(bytes).map { ascii($0.utf8.map(lowercased)) }
    }

    /// UUID text from sysfs or IOKit: trimmed, exactly `8-4-4-4-12` hex digits, re-emitted lowercase.
    static func uuidText(_ bytes: [UInt8]) -> String? {
        let trimmed = Array(trim(bytes))
        guard trimmed.count == 36 else { return nil }
        for (index, byte) in trimmed.enumerated() {
            if [8, 13, 18, 23].contains(index) {
                guard byte == UInt8(ascii: "-") else { return nil }
            } else {
                guard isHexDigit(byte) else { return nil }
            }
        }
        return ascii(trimmed.map(lowercased))
    }

    /// MAC text: trimmed, six groups of two hex digits separated by `:`, lowercase.
    static func macText(_ bytes: [UInt8]) -> String? {
        let trimmed = Array(trim(bytes))
        guard trimmed.count == 17 else { return nil }
        for (index, byte) in trimmed.enumerated() {
            if index % 3 == 2 {
                guard byte == UInt8(ascii: ":") else { return nil }
            } else {
                guard isHexDigit(byte) else { return nil }
            }
        }
        return ascii(trimmed.map(lowercased))
    }

    /// Not the zero or broadcast address, which a reader never selects.
    static func isUsableMAC(_ mac: String) -> Bool {
        mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff"
    }
}
