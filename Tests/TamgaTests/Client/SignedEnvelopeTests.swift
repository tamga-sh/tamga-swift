import Foundation
import Testing

@testable import Tamga

private let members = #""body":"Ym9keQ==","content_digest":"d","signature_input":"i","signature":"s""#

/// An otherwise valid envelope whose `body` member is the given raw JSON value.
private func envelope(body raw: String) -> String {
    #"{"meta":{"signed":{"body":"# + raw + #","content_digest":"d","signature_input":"i","signature":"s"}}}"#
}

/// The strict envelope parse: a relay must not be able to add, duplicate or
/// retype a member around a genuine signed envelope.
@Suite("Signed envelope parsing")
struct SignedEnvelopeTests {
    private func classify(_ json: String) -> SignedEnvelope.Classification {
        SignedEnvelope.classify(Data(json.utf8))
    }

    private func isMalformed(_ json: String) -> Bool {
        if case .malformed = classify(json) { return true }
        return false
    }

    @Test("exactly the envelope parses, with whitespace and escapes decoded")
    func exactEnvelopeParses() {
        let json = "{ \"meta\" : {\n\t\"signed\":{\(members)} } }\r\n"
        #expect(classify(json) == .signed(SignedEnvelope(
            body: "Ym9keQ==", contentDigest: "d", signatureInput: "i", signature: "s")))

        let escaped = envelope(body: #""a\"\\\/\b\f\n\r\t\u00e9\ud83d\ude00""#)
        guard case .signed(let envelope) = classify(escaped) else {
            Issue.record("escaped envelope must parse")
            return
        }
        #expect(envelope.body == "a\"\\/\u{08}\u{0C}\n\r\t\u{e9}\u{1F600}")
    }

    @Test("JSON without meta.signed is unsigned, whatever else it is",
          arguments: ["{}", "{\"meta\":{}}", "{\"data\":{},\"meta\":{\"ts\":\"x\",\"valid\":true}}", "[]",
                      "{\"meta\":\"signed\"}", "{\"meta\":[\"signed\"]}", "\"text\"", "1",
                      #"{"data":{"n":5,"f":-1.5E+3,"z":0,"ok":false,"x":null,"l":["a",1,[true,{}]]},"meta":{}}"#])
    func unsignedBodies(json: String) {
        #expect(classify(json) == .unsigned)
    }

    /// Foundation resolves a duplicated key differently per platform (the last
    /// one wins on Linux), so a duplicate must never be what decides whether a
    /// reply counts as signed.
    @Test("a duplicated key anywhere makes a reply malformed, never unsigned", arguments: [
        "{\"meta\":{\"signed\":{\(members)}},\"\\u006deta\":{}}",
        "{\"\\u006deta\":{},\"meta\":{\"signed\":{\(members)}}}",
        "{\"meta\":{\"valid\":true},\"meta\":{\"signed\":{\(members)}}}",
        "{\"meta\":{\"signed\":{\(members)},\"sign\\u0065d\":1}}",
        #"{"data":{"a":1,"a":2},"meta":{}}"#,
        #"{"data":[{"a":1,"\u0061":2}]}"#
    ])
    func duplicatesAreMalformed(json: String) {
        #expect(isMalformed(json), "\(json)")
    }

    @Test("JSON that breaks the grammar is malformed, signed or not", arguments: [
        #"{"a":01}"#, #"{"a":1.}"#, #"{"a":.5}"#, #"{"a":1e}"#, #"{"a":-}"#, #"{"a":+1}"#,
        #"{"a":tru}"#, #"{"a":nul}"#, #"{"a":[1,]}"#, #"{"a":[1 2]}"#, #"{"a":NaN}"#, "[", "{\"a\":1}x"
    ])
    func grammarErrorsAreMalformed(json: String) {
        #expect(isMalformed(json), "\(json)")
    }

    @Test("nesting is bounded at 64 levels")
    func nestingIsBounded() {
        let ok = String(repeating: "[", count: 64) + String(repeating: "]", count: 64)
        let deep = String(repeating: "[", count: 65) + String(repeating: "]", count: 65)
        #expect(classify(ok) == .unsigned)
        #expect(isMalformed(deep))
    }

    @Test("anything beside, inside or instead of the four members is malformed", arguments: [
        // an unsigned member next to the envelope, at each level
        "{\"meta\":{\"signed\":{\(members)}},\"data\":{}}",
        "{\"meta\":{\"signed\":{\(members)},\"valid\":\"true\"}}",
        "{\"meta\":{\"signed\":{\(members),\"extra\":\"x\"}}}",
        // a member missing
        #"{"meta":{"signed":{"body":"b","content_digest":"d","signature_input":"i"}}}"#,
        // duplicates, plain and escaped, at each level
        "{\"meta\":{\"signed\":{\(members)}},\"meta\":{\"signed\":{\(members)}}}",
        "{\"meta\":{\"signed\":{\(members)}},\"\\u006deta\":{}}",
        "{\"meta\":{\"signed\":{\(members)},\"signed\":{\(members)}}}",
        "{\"meta\":{\"signed\":{\(members),\"body\":\"other\"}}}",
        "{\"meta\":{\"signed\":{\(members),\"b\\u006fdy\":\"other\"}}}",
        // a non-string leaf
        #"{"meta":{"signed":{"body":1,"content_digest":"d","signature_input":"i","signature":"s"}}}"#,
        #"{"meta":{"signed":{"body":null,"content_digest":"d","signature_input":"i","signature":"s"}}}"#,
        #"{"meta":{"signed":{"body":["b"],"content_digest":"d","signature_input":"i","signature":"s"}}}"#,
        #"{"meta":{"signed":{"body":{},"content_digest":"d","signature_input":"i","signature":"s"}}}"#,
        #"{"meta":{"signed":"x"}}"#,
        // not JSON at all, and broken JSON around a valid shape
        "not json", "", "{\"meta\":{\"signed\":",
        "{\"meta\":{\"signed\":{\(members)}}} trailing",
        "{\"meta\":{\"signed\":{\(members)}}}}",
        "{\"meta\":{\"signed\":{\(members),}}}",
        // string-level defects
        #"{"meta":{"signed":{"body":"a\x","content_digest":"d","signature_input":"i","signature":"s"}}}"#,
        #"{"meta":{"signed":{"body":"\ud83d","content_digest":"d","signature_input":"i","signature":"s"}}}"#,
        #"{"meta":{"signed":{"body":"\ud83dx","content_digest":"d","signature_input":"i","signature":"s"}}}"#,
        #"{"meta":{"signed":{"body":"\ude00","content_digest":"d","signature_input":"i","signature":"s"}}}"#,
        #"{"meta":{"signed":{"body":"\ud83d\u0041","content_digest":"d","signature_input":"i","signature":"s"}}}"#,
        #"{"meta":{"signed":{"body":"\u12G4","content_digest":"d","signature_input":"i","signature":"s"}}}"#,
        envelope(body: "\"a\u{01}\"")
    ])
    func malformedEnvelopes(json: String) {
        #expect(isMalformed(json), "\(json)")
    }

    @Test("a deeper object is refused rather than recursed into")
    func depthIsBounded() {
        let json = envelope(body: #"{"x":{"y":"z"}}"#)
        #expect(isMalformed(json))
    }

    @Test("invalid UTF-8 inside a string is refused")
    func invalidUtf8() {
        var bytes = Array("{\"meta\":{\"signed\":{\"body\":\"".utf8)
        bytes.append(0xFF)
        bytes += Array("\",\"content_digest\":\"d\",\"signature_input\":\"i\",\"signature\":\"s\"}}}".utf8)
        guard case .malformed = SignedEnvelope.classify(Data(bytes)) else {
            Issue.record("invalid UTF-8 must be malformed")
            return
        }
    }

    @Test("a malformed envelope is RESPONSE_SIGNATURE_INVALID through the transport, even without require")
    func malformedIsNeverPassedThrough() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let source = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let members = try EnvelopeEditor.signedMembers(source.response.envelope)
        let signedData = try JSONSerialization.data(withJSONObject: members, options: [.sortedKeys])
        let signed = try #require(String(bytes: signedData, encoding: .utf8))

        let variants = [
            "{\"meta\":{\"signed\":\(signed)},\"data\":{\"valid\":true}}",
            "{\"meta\":{\"signed\":\(signed),\"valid\":true}}",
            "{\"meta\":{\"signed\":\(signed)},\"meta\":{\"signed\":\(signed)}}"
        ]
        for wire in variants {
            for require in [true, false] {
                ResponseSigningTests.expectInvalid(
                    try await ResponseSigningTests.send(source, keys: [vectors.publicKeyB64], require: require,
                                                        wire: wire),
                    step: "envelope", "require=\(require)")
            }
        }
        // A body that is not standard base64 is an envelope defect too.
        let notBase64 = try EnvelopeEditor.replacing(source.response.envelope, member: "body", with: "!!!")
        ResponseSigningTests.expectInvalid(
            try await ResponseSigningTests.send(source, keys: [vectors.publicKeyB64], wire: notBase64),
            step: "envelope", "body not base64")
    }

    /// The anchors: a trailing newline (which `$` would accept) or a digit from
    /// another script (which `\d` would accept) breaks the form, and the
    /// signature must be `sig1=:<base64>:` exactly.
    @Test("signature_input and signature are matched in full, with ASCII digits only")
    func patternsAreAnchoredAndAscii() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let source = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let members = try EnvelopeEditor.signedMembers(source.response.envelope)
        let input = try #require(members["signature_input"])
        let signature = try #require(members["signature"])

        let badInputs = [
            input + "\n", " " + input, input.replacingOccurrences(of: "created=1", with: "created=\u{0661}"),
            input.replacingOccurrences(of: "alg=\"ml-dsa-87\"", with: "alg=\"ed25519\""),
            input.replacingOccurrences(of: "alg=\"ml-dsa-87\"", with: "alg=\"ecdsa-p384-sha384\""),
            input.replacingOccurrences(of: "sig1=", with: "sig2=")
        ]
        for bad in badInputs {
            let wire = try EnvelopeEditor.replacing(source.response.envelope, member: "signature_input", with: bad)
            ResponseSigningTests.expectInvalid(
                try await ResponseSigningTests.send(source, keys: [vectors.publicKeyB64], wire: wire),
                step: "form", bad.debugDescription)
        }
        for bad in [signature + "\n", String(signature.dropLast()), "sig2=" + signature.dropFirst(5)] {
            let wire = try EnvelopeEditor.replacing(source.response.envelope, member: "signature", with: bad)
            ResponseSigningTests.expectInvalid(
                try await ResponseSigningTests.send(source, keys: [vectors.publicKeyB64], wire: wire),
                step: "signature", "signature variant")
        }
    }
}
