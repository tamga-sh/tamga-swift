import Foundation

/// Strict JSON validation for everything this SDK verifies: offline files,
/// offline proofs and signed validation replies. Run it on the exact bytes
/// before a `JSONDecoder` sees them, so two parsers can never read the same
/// document differently.
enum StrictJSON {
    /// Throws `StrictJSONParser.Failure` unless `data` is one well-formed JSON
    /// document under the rules of `StrictJSONParser`.
    static func validate(_ data: Data) throws {
        var parser = StrictJSONParser(bytes: Array(data))
        _ = try parser.parseDocument()
    }

    /// The reason a document was refused, for an error message.
    static func failure(_ data: Data) -> String? {
        do {
            try validate(data)
            return nil
        } catch let error as StrictJSONParser.Failure {
            return error.reason
        } catch {
            return "unparseable"
        }
    }
}

/// A complete RFC 8259 parser that refuses what Foundation lets through or
/// resolves differently per platform: a duplicated member name at any depth
/// (compared after escape decoding), `NaN`/`Infinity`, a number that does not
/// fit a finite double, a lone surrogate, nesting past 64 levels, trailing
/// data. It keeps only objects and strings; every other value is validated
/// and kept as `.other`.
struct StrictJSONParser {
    struct Member {
        let key: String
        let value: Node
    }

    enum Node {
        case object([Member])
        case string(String)
        case other
    }

    struct Failure: Error, CustomStringConvertible {
        let reason: String
        var description: String { reason }
    }

    private let bytes: [UInt8]
    private var index = 0
    private static let maxDepth = 64

    init(bytes: [UInt8]) {
        self.bytes = bytes
    }

    mutating func parseDocument() throws -> Node {
        skipWhitespace()
        let node = try parseValue(depth: 0)
        skipWhitespace()
        guard index == bytes.count else { throw Failure(reason: "trailing data") }
        return node
    }

    private mutating func parseValue(depth: Int) throws -> Node {
        guard index < bytes.count else { throw Failure(reason: "truncated") }
        switch bytes[index] {
        case UInt8(ascii: "{"):
            guard depth < Self.maxDepth else { throw Failure(reason: "nested too deep") }
            return try parseObject(depth: depth + 1)
        case UInt8(ascii: "["):
            guard depth < Self.maxDepth else { throw Failure(reason: "nested too deep") }
            try parseArray(depth: depth + 1)
            return .other
        case UInt8(ascii: "\""):
            return .string(try parseString())
        case UInt8(ascii: "t"):
            try expectLiteral("true")
        case UInt8(ascii: "f"):
            try expectLiteral("false")
        case UInt8(ascii: "n"):
            try expectLiteral("null")
        default:
            try parseNumber()
        }
        return .other
    }

    private mutating func parseArray(depth: Int) throws {
        index += 1
        skipWhitespace()
        if peek(UInt8(ascii: "]")) {
            index += 1
            return
        }
        while true {
            skipWhitespace()
            _ = try parseValue(depth: depth)
            skipWhitespace()
            if peek(UInt8(ascii: ",")) {
                index += 1
                continue
            }
            guard peek(UInt8(ascii: "]")) else { throw Failure(reason: "malformed array") }
            index += 1
            return
        }
    }

    private mutating func expectLiteral(_ literal: String) throws {
        let expected = Array(literal.utf8)
        guard index + expected.count <= bytes.count,
              Array(bytes[index..<(index + expected.count)]) == expected else {
            throw Failure(reason: "unexpected value")
        }
        index += expected.count
    }

    /// `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`
    /// Envelopes are parsed before their signature is checked, so a number is
    /// judged over its bytes: no `String` or `Double` is built for it, except
    /// for the rare lexeme whose magnitude is right at the double limit.
    private mutating func parseNumber() throws {
        let start = index
        if peek(UInt8(ascii: "-")) { index += 1 }
        let integer = index
        if peek(UInt8(ascii: "0")) {
            index += 1
        } else {
            guard skipDigits() > 0 else { throw Failure(reason: "unexpected value") }
        }
        let integerDigits = integer..<index
        var fractionDigits = index..<index
        if peek(UInt8(ascii: ".")) {
            index += 1
            let fraction = index
            guard skipDigits() > 0 else { throw Failure(reason: "malformed number") }
            fractionDigits = fraction..<index
        }
        var exponent = 0
        if peek(UInt8(ascii: "e")) || peek(UInt8(ascii: "E")) {
            index += 1
            let isNegative = peek(UInt8(ascii: "-"))
            if isNegative || peek(UInt8(ascii: "+")) { index += 1 }
            let digits = index
            guard skipDigits() > 0 else { throw Failure(reason: "malformed number") }
            exponent = Self.clampedValue(of: bytes[digits..<index]) * (isNegative ? -1 : 1)
        }
        guard isFinite(start..<index, integer: integerDigits, fraction: fractionDigits, exponent: exponent)
        else { throw Failure(reason: "number out of range") }
    }

    /// Doubles reach 1.797…e308: a number whose leading significant digit
    /// sits at 10^308 is decided by `Double` itself, below is finite, above
    /// is not. Zero and anything that underflows are finite.
    private func isFinite(
        _ lexeme: Range<Int>, integer: Range<Int>, fraction: Range<Int>, exponent: Int
    ) -> Bool {
        let zero = UInt8(ascii: "0")
        let magnitude: Int
        if let first = integer.first(where: { bytes[$0] != zero }) {
            magnitude = integer.upperBound - 1 - first + exponent
        } else if let first = fraction.first(where: { bytes[$0] != zero }) {
            magnitude = fraction.lowerBound - 1 - first + exponent
        } else {
            return true
        }
        let maxMagnitude = 308
        if magnitude != maxMagnitude { return magnitude < maxMagnitude }
        let lexemeText = String(decoding: bytes[lexeme], as: UTF8.self)
        return Double(lexemeText)?.isFinite ?? false
    }

    /// The decimal value of ASCII digits, saturating far beyond any exponent
    /// that matters so a long run of digits cannot overflow.
    private static func clampedValue(of digits: ArraySlice<UInt8>) -> Int {
        let ceiling = 1_000_000
        return digits.reduce(0) { min($0 * 10 + Int($1 - UInt8(ascii: "0")), ceiling) }
    }

    private mutating func skipDigits() -> Int {
        let start = index
        while index < bytes.count, (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(bytes[index]) {
            index += 1
        }
        return index - start
    }

    private mutating func parseObject(depth: Int) throws -> Node {
        index += 1
        var members: [Member] = []
        var seen: Set<String> = []
        skipWhitespace()
        if peek(UInt8(ascii: "}")) {
            index += 1
            return .object(members)
        }
        while true {
            skipWhitespace()
            guard peek(UInt8(ascii: "\"")) else { throw Failure(reason: "expected a member name") }
            let key = try parseString()
            guard seen.insert(key).inserted else { throw Failure(reason: "duplicate member '\(key)'") }
            skipWhitespace()
            try expect(UInt8(ascii: ":"))
            skipWhitespace()
            members.append(Member(key: key, value: try parseValue(depth: depth)))
            skipWhitespace()
            if peek(UInt8(ascii: ",")) {
                index += 1
                continue
            }
            try expect(UInt8(ascii: "}"))
            return .object(members)
        }
    }

    private mutating func parseString() throws -> String {
        index += 1
        var out: [UInt8] = []
        while index < bytes.count {
            let byte = bytes[index]
            index += 1
            switch byte {
            case UInt8(ascii: "\""):
                // `String(bytes:encoding:)` drops a leading U+FEFF, so a key
                // spelt BOM + "meta" would read as "meta" here and not to
                // another parser. `validating:` keeps every scalar.
                guard let text = String(validating: out, as: UTF8.self) else {
                    throw Failure(reason: "invalid UTF-8")
                }
                return text
            case UInt8(ascii: "\\"):
                try appendEscape(to: &out)
            case 0x00..<0x20:
                throw Failure(reason: "control character in string")
            default:
                out.append(byte)
            }
        }
        throw Failure(reason: "unterminated string")
    }

    private mutating func appendEscape(to out: inout [UInt8]) throws {
        guard index < bytes.count else { throw Failure(reason: "truncated escape") }
        let escape = bytes[index]
        index += 1
        switch escape {
        case UInt8(ascii: "\""), UInt8(ascii: "\\"), UInt8(ascii: "/"): out.append(escape)
        case UInt8(ascii: "b"): out.append(0x08)
        case UInt8(ascii: "f"): out.append(0x0C)
        case UInt8(ascii: "n"): out.append(0x0A)
        case UInt8(ascii: "r"): out.append(0x0D)
        case UInt8(ascii: "t"): out.append(0x09)
        case UInt8(ascii: "u"): out.append(contentsOf: Array(String(try unicodeScalar()).utf8))
        default: throw Failure(reason: "invalid escape")
        }
    }

    /// The scalar of a `\uXXXX` escape (the `\u` already consumed), joining a
    /// surrogate pair. A lone surrogate is a failure.
    private mutating func unicodeScalar() throws -> Unicode.Scalar {
        let high = try hex4()
        if (0xD800...0xDBFF).contains(high) {
            guard index + 1 < bytes.count, bytes[index] == UInt8(ascii: "\\"),
                  bytes[index + 1] == UInt8(ascii: "u") else {
                throw Failure(reason: "lone surrogate")
            }
            index += 2
            let low = try hex4()
            guard (0xDC00...0xDFFF).contains(low),
                  let scalar = Unicode.Scalar(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)) else {
                throw Failure(reason: "invalid surrogate pair")
            }
            return scalar
        }
        guard let scalar = Unicode.Scalar(high) else { throw Failure(reason: "lone surrogate") }
        return scalar
    }

    private mutating func hex4() throws -> UInt32 {
        guard index + 4 <= bytes.count else { throw Failure(reason: "invalid \\u escape") }
        var value: UInt32 = 0
        for byte in bytes[index..<(index + 4)] {
            guard let digit = Self.hexDigit(byte) else { throw Failure(reason: "invalid \\u escape") }
            value = value << 4 | digit
        }
        index += 4
        return value
    }

    private static func hexDigit(_ byte: UInt8) -> UInt32? {
        switch byte {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return UInt32(byte - UInt8(ascii: "0"))
        case UInt8(ascii: "a")...UInt8(ascii: "f"): return UInt32(byte - UInt8(ascii: "a") + 10)
        case UInt8(ascii: "A")...UInt8(ascii: "F"): return UInt32(byte - UInt8(ascii: "A") + 10)
        default: return nil
        }
    }

    private func peek(_ byte: UInt8) -> Bool {
        index < bytes.count && bytes[index] == byte
    }

    private mutating func expect(_ byte: UInt8) throws {
        guard peek(byte) else { throw Failure(reason: "malformed object") }
        index += 1
    }

    private mutating func skipWhitespace() {
        while index < bytes.count, [0x20, 0x09, 0x0A, 0x0D].contains(bytes[index]) {
            index += 1
        }
    }
}
