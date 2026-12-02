import Foundation

/// Reads a disk serial out of a `/run/udev/data/b<maj>:<min>` file.
///
/// Only lines that start exactly `E:` count and only the LF byte ends a line:
/// a CR, VT, FF, NEL, U+2028 or U+2029 does not, so a key after one of them is
/// not at a line start. The file is never decoded as a whole.
enum UdevText {
    /// In priority order, which is not line order.
    private static let keys = ["ID_SERIAL_SHORT", "ID_SCSI_SERIAL"].map { Array($0.utf8) }

    /// One candidate per key: absent if the key has no line, otherwise the
    /// pipeline's result for the first line carrying it.
    static func candidates(in bytes: [UInt8]) -> [HardwareCandidate] {
        var found = [[UInt8]?](repeating: nil, count: keys.count)
        for line in bytes.split(separator: 0x0A, omittingEmptySubsequences: false) {
            guard line.starts(with: [UInt8(ascii: "E"), UInt8(ascii: ":")]),
                  let equals = line.firstIndex(of: UInt8(ascii: "=")) else { continue }
            let key = Array(line[(line.startIndex + 2)..<equals])
            if let slot = keys.firstIndex(of: key), found[slot] == nil {
                found[slot] = Array(line[(equals + 1)...])
            }
        }
        return found.map { value in
            value.map { .present(HardwareFallback.serial($0)) } ?? .absent
        }
    }

    static func serial(in bytes: [UInt8]) -> HardwareRead {
        HardwareFallback.resolve(candidates(in: bytes))
    }
}
