import Foundation
import Tamga

/// Encoding shared by the payload types. Internal: the public surface is the
/// payload structs and the builders on `TestSigningKey`.
enum TestJSON {
    /// RFC 3339 with millisecond precision and a `Z` offset, the spelling the
    /// server writes for every timestamp.
    static func rfc3339Millis(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: date)
    }

    static func now() -> Int64 {
        Int64(Date().timeIntervalSince1970)
    }

    /// A JSON string literal (quotes and escapes included) for `text`.
    static func literal(_ text: String) throws -> String {
        try string(encode(text))
    }

    static func string(_ data: Data) throws -> String {
        guard let text = String(data: data, encoding: .utf8) else {
            throw TestSignerError.encodingFailed("the JSON is not UTF-8")
        }
        return text
    }

    /// Plain `JSONEncoder` output. Member order is the encoder's own, not
    /// guaranteed, so anything whose order is contractual is written by hand.
    static func encode(_ value: some Encodable) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        do {
            return try encoder.encode(value)
        } catch {
            throw TestSignerError.encodingFailed("\(error)")
        }
    }
}

/// The JSON:API document a licence or machine file signs:
/// `{"data": {id, type, attributes}, "meta": {iat, exp?, jti, kid}}`.
struct TestFileDocument: Encodable {
    let data: TestFileResource
    let meta: TestFileMeta
}

struct TestFileResource: Encodable {
    let id: String
    let type: String
    let attributes: [String: JSONValue]
}

struct TestFileMeta: Encodable {
    let iat: Int64
    let exp: Int64?
    let jti: String
    let kid: String
}
