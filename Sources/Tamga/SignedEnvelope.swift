import Foundation

/// The body of a signed validation reply:
/// `{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}`.
///
/// Parsed strictly, because a relay must not be able to put an unsigned `data`
/// or `meta.valid` beside a genuine envelope: no member other than these at any
/// level, no duplicated key (compared after escape decoding, so `"\u006deta"`
/// is a duplicate of `"meta"`), and every leaf a string. Foundation's
/// `JSONSerialization` resolves a duplicated key silently, and differently per
/// platform (the last one wins on Linux), so it cannot be the parser that
/// decides whether a reply is signed at all.
struct SignedEnvelope: Equatable {
    let body: String
    let contentDigest: String
    let signatureInput: String
    let signature: String

    enum Classification: Equatable {
        /// No `meta.signed` at all: the reply was not signed.
        case unsigned
        /// `meta.signed` is present but the document is not exactly the envelope.
        case malformed(String)
        case signed(SignedEnvelope)
    }

    private static let signedMembers: Set<String> = ["body", "content_digest", "signature_input", "signature"]

    static func classify(_ data: Data) -> Classification {
        // Only a well-formed JSON document with no duplicated key anywhere and
        // no `meta.signed` is an unsigned reply; what the caller does with that
        // depends on `ResponseSigning.require`. Anything else is either exactly
        // the envelope or malformed, so a broken envelope -- or one hidden
        // behind a duplicated `meta` -- is never mistaken for "not signed".
        let root: StrictJSONParser.Node
        do {
            var parser = StrictJSONParser(bytes: Array(data))
            root = try parser.parseDocument()
        } catch let error as StrictJSONParser.Failure {
            return .malformed(error.reason)
        } catch {
            return .malformed("unparseable")
        }
        guard case .object(let rootMembers) = root,
              let meta = rootMembers.first(where: { $0.key == "meta" })?.value,
              case .object(let metaMembers) = meta,
              metaMembers.contains(where: { $0.key == "signed" }) else {
            return .unsigned
        }
        return envelope(from: root).map(Classification.signed) ?? .malformed("not the envelope shape")
    }

    private static func envelope(from root: StrictJSONParser.Node) -> SignedEnvelope? {
        guard case .object(let rootMembers) = root, rootMembers.count == 1,
              rootMembers[0].key == "meta",
              case .object(let metaMembers) = rootMembers[0].value, metaMembers.count == 1,
              metaMembers[0].key == "signed",
              case .object(let signed) = metaMembers[0].value,
              Set(signed.map(\.key)) == signedMembers, signed.count == signedMembers.count
        else {
            return nil
        }
        var strings: [String: String] = [:]
        for member in signed {
            guard case .string(let value) = member.value else { return nil }
            strings[member.key] = value
        }
        guard let body = strings["body"], let digest = strings["content_digest"],
              let input = strings["signature_input"], let signature = strings["signature"]
        else { return nil }
        return SignedEnvelope(body: body, contentDigest: digest, signatureInput: input, signature: signature)
    }
}

/// A JSON reader for exactly the envelope's grammar: objects and strings, with
/// whitespace. Any other JSON value is a failure, since the envelope has none.
