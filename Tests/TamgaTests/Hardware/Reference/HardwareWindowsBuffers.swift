import Foundation

@testable import Tamga

/// Parsers for the buffers the Windows IOCTLs and `GetAdaptersAddresses`
/// return (contract section 3.3, Windows 2 and 3). Every offset and count is
/// checked against the buffer, with no integer overflow, before it is used.
///
/// The Swift SDK has no Windows reader, so these reference parsers live in the test target: they are
/// checked against the shared vectors and a seeded property test so the same bytes give the same
/// answer as in every other SDK.
enum HardwareWindowsBuffers {
    private static let descriptorHeaderLength = 36
    private static let serialOffsetPosition = 24

    private static func uint32(_ buffer: [UInt8], at offset: Int) -> UInt32 {
        UInt32(buffer[offset]) | UInt32(buffer[offset + 1]) << 8
            | UInt32(buffer[offset + 2]) << 16 | UInt32(buffer[offset + 3]) << 24
    }

    /// The NUL-terminated string at `SerialNumberOffset` of a `STORAGE_DEVICE_DESCRIPTOR`.
    static func storageSerial(_ buffer: [UInt8]) -> HardwareRead {
        guard buffer.count >= descriptorHeaderLength else { return .failure(.missing) }
        let offset = UInt64(uint32(buffer, at: serialOffsetPosition))
        guard offset >= UInt64(descriptorHeaderLength), offset < UInt64(buffer.count),
              let end = buffer[Int(offset)...].firstIndex(of: 0) else { return .failure(.missing) }
        return HardwareFallback.serial(Array(buffer[Int(offset)..<end]))
    }

    /// The lowest disk number (unsigned) of the counted extents of a `VOLUME_DISK_EXTENTS`, or `nil` for `missing`.
    static func lowestDiskNumber(_ buffer: [UInt8]) -> UInt32? {
        guard buffer.count >= 8 else { return nil }
        let count = UInt64(uint32(buffer, at: 0))
        guard count > 0, 8 + 24 * count <= UInt64(buffer.count) else { return nil }
        return (0..<Int(count)).map { uint32(buffer, at: 8 + 24 * $0) }.min()
    }

    struct Adapter: Sendable {
        let name: String
        let ifType: Int
        let address: [UInt8]
    }

    private static let ethernet = 6
    private static let ieee80211 = 71

    /// Ethernet or 802.11 adapters with a six-byte, non-zero, non-broadcast address; the
    /// bytewise-first `AdapterName` wins. Virtual adapters are allowed.
    static func adapterMAC(_ adapters: [Adapter]) -> HardwareRead {
        let eligible = adapters
            .filter { [ethernet, ieee80211].contains($0.ifType) }
            .compactMap { adapter -> (name: [UInt8], mac: String)? in
                guard let mac = HardwareNormalise.macBytes(adapter.address),
                      HardwareNormalise.isUsableMAC(mac) else { return nil }
                return (Array(adapter.name.utf8), mac)
            }
        guard let first = eligible.min(by: { $0.name.lexicographicallyPrecedes($1.name) }) else {
            return .failure(.missing)
        }
        return .success(first.mac)
    }
}
