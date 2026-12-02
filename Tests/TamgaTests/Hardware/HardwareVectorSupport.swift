import Foundation
import Testing

@testable import Tamga

/// Loads the frozen shared hardware-fingerprint vectors from the test bundle.
///
/// The files are copied from the planning folder and never produced here.
/// Tests iterate them; no case is named inline.
enum HWVectors {
    static var root: URL {
        guard let url = Bundle.module.url(forResource: "Hardware", withExtension: nil) else {
            preconditionFailure("the Hardware fixture folder is missing from the test bundle")
        }
        return url
    }

    static func decode<T: Decodable>(_ type: T.Type, _ file: String) throws -> T {
        try JSONDecoder().decode(type, from: Data(contentsOf: root.appendingPathComponent(file)))
    }

    /// For `arguments:`, which cannot throw: an unreadable file yields no cases and
    /// `vectorFilesAreLoaded` then fails loudly.
    static func load<T: Decodable>(_ type: T.Type, _ file: String) -> T? {
        try? decode(type, file)
    }

    /// Fails the run (a trap, never a silent drop) on an odd length or a pair that is not hex: a vector
    /// that decodes to other bytes than the file holds would make a test prove nothing.
    static func bytes(hex: String) -> [UInt8] {
        guard let decoded = decodeHex(hex) else {
            preconditionFailure("not even-length hexadecimal in a vector: \(hex.prefix(40))")
        }
        return decoded
    }

    /// The decision behind `bytes(hex:)`, as a pure function so it can be tested on every platform
    /// (`#expect(processExitsWith:)` is unavailable on iOS). Every character must be one of
    /// `0-9a-fA-F`, checked explicitly: `UInt8(_:radix:)` alone accepts a sign (`+f`, `-0`).
    static func decodeHex(_ hex: String) -> [UInt8]? {
        let digits = Array(hex.utf8)
        guard digits.count.isMultiple(of: 2) else { return nil }
        var result: [UInt8] = []
        result.reserveCapacity(digits.count / 2)
        for start in stride(from: 0, to: digits.count, by: 2) {
            guard let high = nibble(digits[start]), let low = nibble(digits[start + 1]) else { return nil }
            result.append(high << 4 | low)
        }
        return result
    }

    private static func nibble(_ digit: UInt8) -> UInt8? {
        switch digit {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return digit - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): return digit - UInt8(ascii: "a") + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"): return digit - UInt8(ascii: "A") + 10
        default: return nil
        }
    }

    /// Cases an SDK's types cannot express are skipped and counted here, as the vectors' README allows.
    static func logSkipped(_ suite: String, _ count: Int, _ why: String) {
        if count > 0 { print("hardware vectors [\(suite)]: skipped \(count) case(s): \(why)") }
    }
}

/// `{"value": "..."}` or `{"reason": "..."}`.
struct VExpect: Decodable, Sendable, Equatable {
    let value: String?
    let reason: String?

    /// Whether a reader result matches this expectation. A failure matches on its wire string.
    func matches(_ read: HardwareRead) -> Bool {
        switch read {
        case .success(let text): return value == text && reason == nil
        case .failure(let failure): return reason == failure.wire && value == nil
        }
    }
}

extension HardwareRead {
    /// Readable on failure, without echoing more than the case needs.
    var summary: String {
        switch self {
        case .success(let text): return "value \(text)"
        case .failure(let reason): return "reason \(reason.wire)"
        }
    }
}

/// A reader that answers from a table and fails the test when asked for an unlisted key.
final class RecordingReader: HardwareSourceReading, @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0
    let answers: [String: VExpect]

    init(answers: [String: VExpect]) {
        self.answers = answers
    }

    var readCount: Int { lock.withLock { calls } }

    private func answer(_ key: String) -> HardwareRead {
        lock.withLock { calls += 1 }
        guard let expect = answers[key] else {
            Issue.record("reader key \(key) was read but is not listed in the case")
            return .failure(.missing)
        }
        if let value = expect.value { return .success(value) }
        switch expect.reason {
        case "permission-denied": return .failure(.permissionDenied)
        case "placeholder": return .failure(.placeholder)
        case "io-error": return .failure(.ioError(code: 5))
        case "not-on-this-platform": return .failure(.notOnThisPlatform)
        default: return .failure(.missing)
        }
    }

    /// The Windows `smbios-serial` has no reader of its own: it is the ordered
    /// fallback of the system serial and then the baseboard serial.
    func read(_ source: FingerprintSource) -> HardwareRead {
        guard source == .smbiosSerial, answers[source.label] == nil else { return answer(source.label) }
        let system = answer("smbios-system-serial")
        if case .success = system { return system }
        let board = answer("smbios-board-serial")
        return HardwareFallback.resolve([.present(system), .present(board)])
    }
}
