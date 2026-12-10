import Foundation
import Testing

@testable import Tamga

/// `StrictJSON` judges numbers over their bytes (no `Double` per number) and
/// keeps every scalar of a string, a leading U+FEFF included.
@Suite("Strict JSON: numbers and string scalars")
struct StrictJSONTests {
    private func failure(_ json: String) -> String? {
        StrictJSON.failure(Data(json.utf8))
    }

    @Test("numbers that fit a finite double are accepted", arguments: [
        "0", "-0", "0.0", "0e999999999", "0.000e-5", "1", "-1.5e3", "1e-400", "0.0001e310",
        "1.7976931348623157e308", "1.7976931348623158e308", "10e307", "0.1e309",
        "1e0000000000000000000000000000308", "-1.7976931348623157E+308"
    ])
    func finiteNumbers(number: String) {
        #expect(failure("[\(number)]") == nil, "\(number)")
    }

    @Test("numbers beyond the double range are refused", arguments: [
        "1e309", "-1e309", "1.8e308", "1.7976931348623159e308", "100e307", "0.01e311", "1e400",
        "1e99999999999999999999999", "1" + String(repeating: "0", count: 309),
        "-" + String(repeating: "9", count: 400) + ".5"
    ])
    func overflowingNumbers(number: String) {
        #expect(failure("[\(number)]") == "number out of range", "\(number)")
    }

    @Test("a 309-digit integer below the limit is accepted, one at the limit's next power is not")
    func longIntegersAroundTheLimit() {
        #expect(failure("[" + String(repeating: "1", count: 309) + "]") == nil)
        #expect(failure("[" + String(repeating: "1", count: 310) + "]") == "number out of range")
    }

    @Test("a leading U+FEFF is kept in a member name")
    func byteOrderMarkIsKept() {
        let bom = "\u{FEFF}"
        #expect(failure(#"{"a":1,""# + bom + #"a":2}"#) == nil)
        #expect(failure(#"{""# + bom + #"a":1,""# + bom + #"a":2}"#) == "duplicate member '" + bom + "a'")
    }

    @Test("an envelope whose meta is spelt with a leading U+FEFF is not the envelope")
    func byteOrderMarkMetaIsUnsigned() {
        let signed = #"{"signed":{"body":"e30=","content_digest":"d","signature_input":"i","signature":"s"}}"#
        let json = "{\"\u{FEFF}meta\":" + signed + "}"
        #expect(SignedEnvelope.classify(Data(json.utf8)) == .unsigned)
        #expect(SignedEnvelope.classify(Data(("{\"meta\":" + signed + "}").utf8)) != .unsigned)
    }
}
