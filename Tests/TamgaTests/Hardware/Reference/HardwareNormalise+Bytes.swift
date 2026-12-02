import Foundation

@testable import Tamga

/// Byte-level normalisers used only by the SMBIOS and Windows-buffer reference parsers, which the
/// Swift SDK does not ship (it has no Windows reader). They live in the test target and are checked
/// against the shared vectors so the same bytes give the same answer as in every other SDK.
extension HardwareNormalise {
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
}
