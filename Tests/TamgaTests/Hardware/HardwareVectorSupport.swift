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
        let digits = Array(hex.utf8)
        precondition(digits.count.isMultiple(of: 2), "odd-length hex in a vector: \(hex.prefix(40))")
        var result: [UInt8] = []
        for start in stride(from: 0, to: digits.count, by: 2) {
            let pair = String(bytes: digits[start..<(start + 2)], encoding: .utf8) ?? ""
            guard let byte = UInt8(pair, radix: 16) else {
                preconditionFailure("non-hex pair at \(start) in a vector: \(hex.prefix(40))")
            }
            result.append(byte)
        }
        return result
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
