import Foundation

@testable import Tamga

/// The three SMBIOS results the Windows reader needs, each already normalised
/// and placeholder-gated.
struct SMBIOSFields: Sendable {
    var systemUUID: HardwareRead = .failure(.missing)
    var systemSerial: HardwareRead = .failure(.missing)
    var boardSerial: HardwareRead = .failure(.missing)
}

/// A bounds-checked walk over an SMBIOS structure table (contract section 3.3,
/// Windows). It never trusts a length from the firmware: every offset is
/// checked against the table before it is read, and a structure that does not
/// fit stops the walk and leaves its fields `missing`.
///
/// The Swift SDK has no Windows reader, so this reference parser lives in the test target: it is
/// checked against the shared vectors and a seeded property test so the same bytes give the same
/// answer as in every other SDK.
enum HardwareSMBIOS {
    private static let endOfTable: UInt8 = 127
    private static let systemInformation: UInt8 = 1
    private static let baseboard: UInt8 = 2
    private static let headerLength = 4
    private static let rawHeaderLength = 8

    /// The `GetSystemFirmwareTable('RSMB')` buffer: an 8-byte header, then the table bounded by `Length`.
    static func fields(raw: [UInt8]) -> SMBIOSFields {
        guard raw.count >= rawHeaderLength else { return SMBIOSFields() }
        // 64-bit arithmetic: shifting a byte into bit 24 of a 32-bit `Int` can go negative.
        let length = UInt64(raw[4]) | UInt64(raw[5]) << 8 | UInt64(raw[6]) << 16 | UInt64(raw[7]) << 24
        let available = UInt64(raw.count - rawHeaderLength)
        let end = rawHeaderLength + Int(min(length, available))
        return fields(version: (Int(raw[1]), Int(raw[2])), table: Array(raw[rawHeaderLength..<end]))
    }

    static func fields(version: (major: Int, minor: Int), table: [UInt8]) -> SMBIOSFields {
        var result = SMBIOSFields()
        var seenSystem = false
        var seenBoard = false
        var position = 0
        while position + headerLength <= table.count {
            let type = table[position]
            let length = Int(table[position + 1])
            if type == endOfTable || length < headerLength { break }
            let formattedEnd = position + length
            guard formattedEnd <= table.count, let setEnd = stringSetEnd(table, from: formattedEnd) else { break }
            let strings = stringSet(table, from: formattedEnd, to: setEnd)

            if type == systemInformation, !seenSystem {
                seenSystem = true
                result.systemUUID = uuid(table, at: position, length: length, version: version)
                result.systemSerial = serial(table, at: position, length: length, strings: strings)
            } else if type == baseboard, !seenBoard {
                seenBoard = true
                result.boardSerial = serial(table, at: position, length: length, strings: strings)
            }
            position = setEnd
        }
        return result
    }

    /// The offset just past the double NUL that ends the string set, or `nil` if it is not inside the table.
    private static func stringSetEnd(_ table: [UInt8], from start: Int) -> Int? {
        var index = start
        while index + 1 < table.count {
            if table[index] == 0, table[index + 1] == 0 { return index + 2 }
            index += 1
        }
        return nil
    }

    private static func stringSet(_ table: [UInt8], from start: Int, to end: Int) -> [[UInt8]] {
        let body = Array(table[start..<(end - 2)])
        guard !body.isEmpty else { return [] }
        return body.split(separator: 0, omittingEmptySubsequences: false).map(Array.init)
    }

    private static func uuid(_ table: [UInt8], at position: Int, length: Int,
                             version: (major: Int, minor: Int)) -> HardwareRead {
        guard length >= 0x18 else { return .failure(.missing) }
        let bytes = Array(table[(position + 8)..<(position + 24)])
        return HardwareFallback.gate(HardwareNormalise.uuid(smbios: bytes, version: version))
    }

    private static func serial(_ table: [UInt8], at position: Int, length: Int, strings: [[UInt8]]) -> HardwareRead {
        guard length >= 0x08 else { return .failure(.missing) }
        let index = Int(table[position + 7])
        guard index >= 1, index <= strings.count else { return .failure(.missing) }
        return HardwareFallback.serial(strings[index - 1])
    }
}
