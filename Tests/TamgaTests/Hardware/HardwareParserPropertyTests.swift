import Foundation
import Testing

@testable import Tamga

/// A small deterministic generator (SplitMix64), so a failing case can be replayed from its seed.
struct SeededGenerator: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) {
        state = seed
    }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var mixed = state
        mixed = (mixed ^ (mixed >> 30)) &* 0xBF58_476D_1CE4_E5B9
        mixed = (mixed ^ (mixed >> 27)) &* 0x94D0_49BB_1331_11EB
        return mixed ^ (mixed >> 31)
    }
}

/// Parsers must never trust a length from firmware or the kernel (contract 3.11.6, 7.1): on arbitrary
/// and on mutated-valid input they must not trap, must not read out of bounds, and must only ever give
/// a value of the right shape or one of the reasons the parser can produce.
@Suite("Hardware parsers: seeded properties")
struct HardwareParserPropertyTests {
    private static let iterations = 4_000

    /// A mutation of a valid input: flipped bytes, a cut, an extension, or a field set to an extreme.
    private static func mutate(_ input: [UInt8], _ rng: inout SeededGenerator) -> [UInt8] {
        var bytes = input
        for _ in 0..<Int.random(in: 0...4, using: &rng) {
            let any = UInt8.random(in: 0...255, using: &rng)
            switch Int.random(in: 0..<5, using: &rng) {
            case 0 where !bytes.isEmpty:
                bytes[Int.random(in: 0..<bytes.count, using: &rng)] = any
            case 1 where !bytes.isEmpty:
                bytes = Array(bytes.prefix(Int.random(in: 0..<bytes.count, using: &rng)))
            case 2:
                bytes += (0..<Int.random(in: 0...16, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) }
            case 3 where !bytes.isEmpty:
                let extremes: [UInt8] = [0, 0xFF, 0x7F, 0x80]
                let extreme = extremes.randomElement(using: &rng) ?? 0
                bytes[Int.random(in: 0..<bytes.count, using: &rng)] = extreme
            default:
                bytes.insert(any, at: Int.random(in: 0...bytes.count, using: &rng))
            }
        }
        return bytes
    }

    private static func randomBytes(_ rng: inout SeededGenerator, maxCount: Int) -> [UInt8] {
        (0..<Int.random(in: 0...maxCount, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) }
    }

    /// A usable value is ASCII `0x20`-`0x7E`, trimmed, not empty.
    private static func isCleanSerial(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        return !bytes.isEmpty && bytes.allSatisfy { (0x20...0x7E).contains($0) }
            && bytes.first != 0x20 && bytes.last != 0x20
    }

    private static func isUUID(_ text: String) -> Bool {
        HardwareNormalise.uuidText(Array(text.utf8)) == text
    }

    private static func holds(_ read: HardwareRead, shape: (String) -> Bool) -> Bool {
        switch read {
        case .success(let value): return shape(value) && !HardwarePlaceholder.isPlaceholder(value)
        case .failure(let reason): return reason == .missing || reason == .placeholder
        }
    }

    @Test("the SMBIOS walker never traps and only gives clean values, on random and mutated tables")
    func smbiosWalker() {
        var rng = SeededGenerator(seed: 0x5342_494F_53)
        let corpus = SMBIOSCase.all.map { HWVectors.bytes(hex: $0.tableHex) }
        var usable = 0
        for iteration in 0..<Self.iterations {
            let table = iteration.isMultiple(of: 2)
                ? Self.randomBytes(&rng, maxCount: 600)
                : Self.mutate(corpus[iteration % corpus.count], &rng)
            let version = (Int.random(in: 0...4, using: &rng), Int.random(in: 0...9, using: &rng))
            let fields = HardwareSMBIOS.fields(version: version, table: table)

            #expect(Self.holds(fields.systemUUID, shape: Self.isUUID), "seed iteration \(iteration)")
            #expect(Self.holds(fields.systemSerial, shape: Self.isCleanSerial), "seed iteration \(iteration)")
            #expect(Self.holds(fields.boardSerial, shape: Self.isCleanSerial), "seed iteration \(iteration)")
            if case .success = fields.systemSerial { usable += 1 }
        }
        // Not vacuous: mutated valid tables still yield values often enough to exercise the success path.
        #expect(usable > 200, "only \(usable) usable serials")
    }

    @Test("the RawSMBIOSData reader ignores everything past Length and never traps on a wild Length")
    func smbiosRaw() {
        var rng = SeededGenerator(seed: 0x5241_5721)
        let corpus = SMBIOSRawCase.all.map { HWVectors.bytes(hex: $0.rawHex) }
        for iteration in 0..<Self.iterations {
            let raw = iteration.isMultiple(of: 2)
                ? Self.randomBytes(&rng, maxCount: 600)
                : Self.mutate(corpus[iteration % corpus.count], &rng)
            let fields = HardwareSMBIOS.fields(raw: raw)
            #expect(Self.holds(fields.systemSerial, shape: Self.isCleanSerial), "iteration \(iteration)")

            // Bytes beyond the declared Length are never read: appending garbage changes nothing.
            if raw.count >= 8 {
                let length = Int(raw[4]) | Int(raw[5]) << 8 | Int(raw[6]) << 16
                if raw[7] == 0, length <= raw.count - 8 {
                    let extended = raw + Self.randomBytes(&rng, maxCount: 64)
                    let again = HardwareSMBIOS.fields(raw: extended)
                    #expect(again.systemUUID == fields.systemUUID && again.systemSerial == fields.systemSerial
                        && again.boardSerial == fields.boardSerial, "iteration \(iteration)")
                }
            }
        }
    }

    @Test("the Windows buffer parsers never trap and only give what is inside the buffer")
    func windowsBuffers() {
        var rng = SeededGenerator(seed: 0x5749_4E44)
        let windows = WindowsBuffersFile.load
        let descriptors = (windows?.storageDescriptors ?? []).map { HWVectors.bytes(hex: $0.bufferHex) }
        let extents = (windows?.diskExtents ?? []).map { HWVectors.bytes(hex: $0.bufferHex) }
        for iteration in 0..<Self.iterations {
            let descriptor = iteration.isMultiple(of: 2)
                ? Self.randomBytes(&rng, maxCount: 200) : Self.mutate(descriptors[iteration % descriptors.count], &rng)
            #expect(Self.holds(HardwareWindowsBuffers.storageSerial(descriptor), shape: Self.isCleanSerial))

            let buffer = iteration.isMultiple(of: 2)
                ? Self.randomBytes(&rng, maxCount: 200) : Self.mutate(extents[iteration % extents.count], &rng)
            if let lowest = HardwareWindowsBuffers.lowestDiskNumber(buffer) {
                let count = Int(UInt32(buffer[0]) | UInt32(buffer[1]) << 8 | UInt32(buffer[2]) << 16)
                #expect(buffer[3] == 0 && count > 0 && 8 + 24 * count <= buffer.count, "iteration \(iteration)")
                let disks = (0..<count).map { index -> UInt32 in
                    let at = 8 + 24 * index
                    return UInt32(buffer[at]) | UInt32(buffer[at + 1]) << 8
                        | UInt32(buffer[at + 2]) << 16 | UInt32(buffer[at + 3]) << 24
                }
                #expect(disks.min() == lowest, "iteration \(iteration)")
            }
        }
    }

    @Test("adapter selection only gives a six-byte, non-zero, non-broadcast address of an Ethernet or 802.11 adapter")
    func adapterSelection() {
        var rng = SeededGenerator(seed: 0x4144_4150)
        for iteration in 0..<Self.iterations {
            let adapters = (0..<Int.random(in: 0...6, using: &rng)).map { _ in
                HardwareWindowsBuffers.Adapter(
                    name: String((0..<Int.random(in: 0...8, using: &rng)).map { _ in
                        Character(UnicodeScalar(UInt8.random(in: 0x20...0x7E, using: &rng))) }),
                    ifType: [6, 71, 24, 131, 0].randomElement(using: &rng) ?? 6,
                    address: Self.randomBytes(&rng, maxCount: 8))
            }
            guard case .success(let mac) = HardwareWindowsBuffers.adapterMAC(adapters) else { continue }
            #expect(HardwareNormalise.macText(Array(mac.utf8)) == mac && HardwareNormalise.isUsableMAC(mac),
                    "iteration \(iteration)")
            #expect(adapters.contains { [6, 71].contains($0.ifType) && HardwareNormalise.macBytes($0.address) == mac })
        }
    }

    @Test("the udev parser never traps, and a serial it returns occurs in the input as clean ASCII")
    func udevParser() {
        var rng = SeededGenerator(seed: 0x5544_4556)
        let corpus = UdevCase.all.map { $0.textHex.map(HWVectors.bytes(hex:)) ?? Array(($0.text ?? "").utf8) }
        var usable = 0
        for iteration in 0..<Self.iterations {
            let input = iteration.isMultiple(of: 2)
                ? Self.randomBytes(&rng, maxCount: 400) : Self.mutate(corpus[iteration % corpus.count], &rng)
            let result = UdevText.serial(in: input)

            #expect(Self.holds(result, shape: Self.isCleanSerial), "iteration \(iteration)")
            if case .success(let serial) = result {
                usable += 1
                let needle = Array(serial.utf8)
                let found = input.indices.contains { start in
                    start + needle.count <= input.count && Array(input[start..<(start + needle.count)]) == needle
                }
                #expect(found, "iteration \(iteration): the serial is not in the input")
            }
        }
        #expect(usable > 200, "only \(usable) usable serials")
    }
}
