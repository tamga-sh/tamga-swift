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

    /// Raw SMBIOS UUID bytes. From SMBIOS 2.6 on (compared as a tuple, so 3.0
    /// swaps) the first three fields are little-endian and are swapped; before
    /// that the bytes are in RFC 4122 order. This is the Linux kernel's `dmi_scan.c` rule.
    static func uuid(smbios bytes: [UInt8], version: (major: Int, minor: Int)) -> String? {
        guard bytes.count == 16 else { return nil }
        var ordered = bytes
        if (version.major, version.minor) >= (2, 6) {
            ordered = Array(bytes[0..<4].reversed()) + Array(bytes[4..<6].reversed())
                + Array(bytes[6..<8].reversed()) + Array(bytes[8...])
        }
        let hex = Array("0123456789abcdef".utf8)
        var text: [UInt8] = []
        for (index, byte) in ordered.enumerated() {
            if [4, 6, 8, 10].contains(index) { text.append(UInt8(ascii: "-")) }
            text.append(hex[Int(byte >> 4)])
            text.append(hex[Int(byte & 0x0F)])
        }
        return ascii(text)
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

    /// MAC bytes: exactly six.
    static func macBytes(_ bytes: [UInt8]) -> String? {
        guard bytes.count == 6 else { return nil }
        let hex = Array("0123456789abcdef".utf8)
        var text: [UInt8] = []
        for (index, byte) in bytes.enumerated() {
            if index > 0 { text.append(UInt8(ascii: ":")) }
            text.append(hex[Int(byte >> 4)])
            text.append(hex[Int(byte & 0x0F)])
        }
        return ascii(text)
    }

    /// Not the zero or broadcast address, which a reader never selects.
    static func isUsableMAC(_ mac: String) -> Bool {
        mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff"
    }
}
