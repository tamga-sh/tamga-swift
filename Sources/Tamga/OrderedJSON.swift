import Foundation

/// The request bodies of the signed validation routes, serialised once and in a
/// fixed member order.
///
/// A signed reply covers the digest of the exact request bytes, so the bytes
/// hashed and the bytes sent must be the same, and they must not depend on
/// `Dictionary` iteration order, which Swift randomises per process. These
/// bodies are small and their shape is fixed, so they are written by hand:
/// `{"key":…,"scope":{…}}` for validate-key and `{"meta":{"scope":{…},
/// "skip_touch":…}}` for validate. The scope members follow `Scope`'s
/// declaration order; `version` and `checksum` are never sent.
enum OrderedJSON {
    static func validateKeyBody(key: String, scope: Scope?) -> Data {
        var members = [member("key", literal(key))]
        if let scope = scopeObject(scope) { members.append(member("scope", scope)) }
        return Data(object(members).utf8)
    }

    static func validateBody(_ options: ValidateOptions) -> Data {
        var meta: [String] = []
        if let scope = scopeObject(options.scope) { meta.append(member("scope", scope)) }
        meta.append(member("skip_touch", options.skipTouch ? "true" : "false"))
        return Data(object([member("meta", object(meta))]).utf8)
    }

    /// `nil` when the scope asserts nothing.
    private static func scopeObject(_ scope: Scope?) -> String? {
        guard let scope else { return nil }
        var members: [String] = []
        let strings: [(String, String?)] = [
            ("product", scope.product), ("policy", scope.policy), ("user", scope.user),
            ("environment", scope.environment), ("fingerprint", scope.fingerprint)
        ]
        for (name, value) in strings {
            if let value { members.append(member(name, literal(value))) }
        }
        if let entitlements = scope.entitlements, !entitlements.isEmpty {
            members.append(member("entitlements", "[" + entitlements.map(literal).joined(separator: ",") + "]"))
        }
        return members.isEmpty ? nil : object(members)
    }

    private static func member(_ name: String, _ json: String) -> String { literal(name) + ":" + json }

    private static func object(_ members: [String]) -> String { "{" + members.joined(separator: ",") + "}" }

    /// A JSON string literal, escaped by Foundation.
    private static func literal(_ text: String) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        guard let data = try? encoder.encode(text), let json = String(data: data, encoding: .utf8) else {
            // Encoding a String cannot fail; an empty literal keeps the body well-formed regardless.
            return "\"\""
        }
        return json
    }
}
