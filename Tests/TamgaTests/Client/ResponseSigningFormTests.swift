import Foundation
import Testing

@testable import Tamga

/// The `signature_input` form pattern on its own. Several of these inputs would
/// also fail a later step (`Int64` cannot read another script's digits, a
/// 13-digit `created` fails the skew check), so the pattern is tested directly
/// as well as through the transport: `[0-9]` must not become `\d`, the bounds
/// must not widen, and the keyid must stay lower-case hex.
@Suite("Signed validation responses: the signature_input form")
struct ResponseSigningFormTests {
    static func source() throws -> (SignatureVectorCase, String) {
        let vectors = try ResponseSignatureVectors.load()
        let source = try #require(vectors.cases.first { $0.name == "valid_validate_key_with_body" })
        let input = try #require(try EnvelopeEditor.signedMembers(source.response.envelope)["signature_input"])
        return (source, input)
    }

    /// `created`'s ASCII digits moved to the block whose zero is `zero`.
    static func digits(_ ascii: String, zero: UInt32) -> String {
        String(String.UnicodeScalarView(ascii.unicodeScalars.compactMap { Unicode.Scalar($0.value - 0x30 + zero) }))
    }

    static func badInputs(_ input: String, parts: Parts) -> [(String, String)] {
        let (created, kid, nonce) = (parts.created, parts.kid, parts.nonce)
        let arabicIndic = digits(created, zero: 0x0660)
        let fullwidth = digits(created, zero: 0xFF10)
        func replacing(_ old: String, _ new: String) -> String {
            input.replacingOccurrences(of: old, with: new)
        }
        return [
            ("Arabic-Indic digits", replacing("created=\(created)", "created=\(arabicIndic)")),
            ("fullwidth digits", replacing("created=\(created)", "created=\(fullwidth)")),
            ("13-digit created", replacing("created=\(created)", "created=\(created)000")),
            ("upper-case keyid", replacing("keyid=\"\(kid)\"", "keyid=\"\(kid.uppercased())\"")),
            ("15-character nonce", replacing("nonce=\"\(nonce)\"", "nonce=\"\(nonce.prefix(15))\"")),
            ("65-character nonce",
             replacing("nonce=\"\(nonce)\"", "nonce=\"\(nonce + String(repeating: "a", count: 65 - nonce.count))\""))
        ]
    }

    struct Parts {
        let created: String
        let kid: String
        let nonce: String
    }

    static func parts(_ input: String) throws -> Parts {
        let match = try #require(ResponseSignatureVerifier.canonicalFormMatch(input, hasRequestBody: true))
        let field = { (index: Int) throws -> String in
            String(input[try #require(Range(match.range(at: index), in: input))])
        }
        return Parts(created: try field(1), kid: try field(2), nonce: try field(3))
    }

    @Test("the vector's own input matches, and each distorted copy is refused by the pattern")
    func patternRefusesEachDistortion() throws {
        let (_, input) = try Self.source()
        let parts = try Self.parts(input)
        #expect(parts.kid != parts.kid.uppercased(), "the vector kid must contain a hex letter")
        #expect((16...64).contains(parts.nonce.count))
        #expect(parts.created.count < 12)
        for (name, bad) in Self.badInputs(input, parts: parts) {
            #expect(bad != input, "\(name) changed nothing")
            #expect(ResponseSignatureVerifier.canonicalFormMatch(bad, hasRequestBody: true) == nil, "\(name)")
        }
    }

    @Test("each distorted copy fails the transport at (form)")
    func transportFailsAtForm() async throws {
        let vectors = try ResponseSignatureVectors.load()
        let (source, input) = try Self.source()
        for (name, bad) in Self.badInputs(input, parts: try Self.parts(input)) {
            let wire = try EnvelopeEditor.replacing(source.response.envelope, member: "signature_input", with: bad)
            ResponseSigningTests.expectInvalid(
                try await ResponseSigningTests.send(source, keys: [vectors.publicKeyB64], wire: wire),
                step: "form", name)
        }
    }

    @Test("the bounds themselves are accepted: a 12-digit created, 16- and 64-character nonces")
    func boundsAreInclusive() throws {
        let (_, input) = try Self.source()
        let parts = try Self.parts(input)
        let (created, nonce) = (parts.created, parts.nonce)
        let accepted = [
            input.replacingOccurrences(of: "created=\(created)", with: "created=999999999999"),
            input.replacingOccurrences(of: "nonce=\"\(nonce)\"", with: "nonce=\"\(nonce.prefix(16))\""),
            input.replacingOccurrences(
                of: "nonce=\"\(nonce)\"", with: "nonce=\"\(nonce + String(repeating: "-", count: 64 - nonce.count))\"")
        ]
        for good in accepted {
            #expect(ResponseSignatureVerifier.canonicalFormMatch(good, hasRequestBody: true) != nil, "\(good)")
        }
    }
}
