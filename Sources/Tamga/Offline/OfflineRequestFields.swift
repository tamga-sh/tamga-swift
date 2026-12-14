import Foundation

/// The `tor1` payload before encoding. The members are written in the wire order of the spec,
/// by hand: the request text is hashed into the digest the bundle echoes, so its bytes must not
/// depend on a JSON library's key order or escaping.
struct OfflineRequestFields {
    static let prefix = "tor1."
    static let maxTextBytes = 1536
    static let maxFingerprintBytes = 255
    static let maxLabelBytes = 64
    static let maxTextMemberBytes = 255

    var kind: OfflineRequestKind
    var accountId: String
    var productId: String
    var licenseId: String?
    var machineId: String?
    var fingerprint: String
    var scheme: String
    var source: String?
    var machine: OfflineMachineInfo
    var nonce: String
    var iat: Int64
    var sdk: String

    /// Validates the fields and renders the request text.
    func encode() throws -> String {
        try validate()
        var json = OfflineJSONWriter()
        json.raw("{\"v\":1")
        json.member("kind", kind.rawValue)
        json.member("account_id", accountId)
        json.member("product_id", productId)
        json.nullableMember("license_id", licenseId)
        json.nullableMember("machine_id", machineId)
        json.member("fingerprint", fingerprint)
        json.raw(",\"fingerprint_meta\":{\"scheme\":")
        json.string(scheme)
        if let source {
            json.raw(",\"source\":")
            json.string(source)
        }
        json.raw("}")
        writeMachine(into: &json)
        json.member("nonce", nonce)
        json.raw(",\"iat\":\(iat)")
        json.member("sdk", sdk)
        json.raw("}")
        let text = Self.prefix + Base64URL.encode(Data(json.output.utf8))
        guard text.utf8.count <= Self.maxTextBytes else {
            throw TamgaOfflineError.requestTooLarge(bytes: text.utf8.count)
        }
        return text
    }

    private func writeMachine(into json: inout OfflineJSONWriter) {
        json.raw(",\"machine\":{")
        var first = true
        func separator() -> String {
            defer { first = false }
            return first ? "" : ","
        }
        for (name, value) in [("name", machine.name), ("hostname", machine.hostname), ("platform", machine.platform)] {
            guard let value else { continue }
            json.raw("\(separator())\"\(name)\":")
            json.string(value)
        }
        let numbers: [(String, Int64?)] = [
            ("cores", machine.cores.map(Int64.init)), ("memory", machine.memory), ("disk", machine.disk)
        ]
        for (name, value) in numbers {
            guard let value else { continue }
            json.raw("\(separator())\"\(name)\":\(value)")
        }
        json.raw("}")
    }

    // MARK: - Validation

    private static func invalid(_ reason: String) -> TamgaOfflineError { .invalidConfiguration(reason) }

    private func validate() throws {
        try validateIds()
        try validateFingerprint()
        try validateMachine()
        guard OfflineText.isCanonicalNonce(nonce) else {
            throw Self.invalid("the nonce must be 32 bytes, base64url without padding")
        }
        try validateSdk()
    }

    private func validateIds() throws {
        switch kind {
        case .activate:
            if machineId != nil { throw Self.invalid("an activate request carries no machine id") }
        case .renew, .deactivate:
            if licenseId == nil || machineId == nil {
                throw Self.invalid("a \(kind.rawValue) request needs a licence id and a machine id")
            }
        }
        let required = [("account id", accountId), ("product id", productId)]
        for (name, value) in required where !OfflineText.isCanonicalUUID(value) {
            throw Self.invalid("the \(name) must be a lower-case canonical UUID")
        }
        let optional = [("licence id", licenseId), ("machine id", machineId)]
        for (name, value) in optional {
            if let value, !OfflineText.isCanonicalUUID(value) {
                throw Self.invalid("the \(name) must be a lower-case canonical UUID")
            }
        }
    }

    private func validateFingerprint() throws {
        let bytes = fingerprint.utf8.count
        guard bytes >= 1, bytes <= Self.maxFingerprintBytes else {
            throw Self.invalid("the fingerprint must be 1 to \(Self.maxFingerprintBytes) bytes")
        }
        guard !fingerprint.unicodeScalars.contains(where: { $0.value == 0 }) else {
            throw Self.invalid("the fingerprint must not contain U+0000")
        }
        guard OfflineText.isValidFreeText(scheme, maxBytes: Self.maxLabelBytes) else {
            throw Self.invalid("the fingerprint scheme is not usable")
        }
        if let source, !OfflineText.isValidFreeText(source, maxBytes: Self.maxLabelBytes) {
            throw Self.invalid("the fingerprint source is not usable")
        }
    }

    private func validateMachine() throws {
        let texts = [("name", machine.name), ("hostname", machine.hostname), ("platform", machine.platform)]
        for (name, value) in texts {
            if let value, !OfflineText.isValidFreeText(value, maxBytes: Self.maxTextMemberBytes) {
                throw Self.invalid("machine \(name) must be 1 to \(Self.maxTextMemberBytes) bytes of plain text")
            }
        }
        if let cores = machine.cores, cores < 0 || cores > Int(Int32.max) {
            throw Self.invalid("machine cores must be between 0 and \(Int32.max)")
        }
        if (machine.memory ?? 0) < 0 || (machine.disk ?? 0) < 0 {
            throw Self.invalid("machine memory and disk cannot be negative")
        }
    }

    private func validateSdk() throws {
        guard OfflineText.isValidFreeText(sdk, maxBytes: Self.maxLabelBytes),
              let slash = sdk.firstIndex(of: "/") else {
            throw Self.invalid("the sdk string must be <name>/<version>, 1 to \(Self.maxLabelBytes) bytes")
        }
        let name = sdk[sdk.startIndex..<slash]
        let version = sdk[sdk.index(after: slash)...]
        let hasVisible = { (part: Substring) in part.unicodeScalars.contains { !$0.properties.isWhitespace } }
        guard hasVisible(name), hasVisible(version) else {
            throw Self.invalid("the sdk string must be <name>/<version> with both parts non-blank")
        }
    }
}

/// Appends JSON the way `serde_json` writes it: only the quote, the backslash and the C0
/// controls are escaped, everything else (U+2028, U+007F, non-ASCII) is written raw. The
/// server and the shared vectors use that spelling, and the request text must be identical
/// across SDKs because its SHA-256 is the digest the bundle echoes.
struct OfflineJSONWriter {
    private(set) var output = ""

    mutating func raw(_ text: String) {
        output += text
    }

    mutating func member(_ name: String, _ value: String) {
        output += ",\"\(name)\":"
        string(value)
    }

    mutating func nullableMember(_ name: String, _ value: String?) {
        guard let value else {
            output += ",\"\(name)\":null"
            return
        }
        member(name, value)
    }

    mutating func string(_ text: String) {
        output += "\""
        for scalar in text.unicodeScalars {
            output += Self.escaped(scalar)
        }
        output += "\""
    }

    private static func escaped(_ scalar: Unicode.Scalar) -> String {
        switch scalar {
        case "\"": return "\\\""
        case "\\": return "\\\\"
        case "\n": return "\\n"
        case "\r": return "\\r"
        case "\t": return "\\t"
        case "\u{08}": return "\\b"
        case "\u{0C}": return "\\f"
        default:
            guard scalar.value < 0x20 else { return String(scalar) }
            return String(format: "\\u%04x", scalar.value)
        }
    }
}
