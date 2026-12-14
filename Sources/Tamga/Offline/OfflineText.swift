import Foundation

/// The input rules of the `tor1` request, mirrored from what the server enforces so a request
/// that would be refused is never built. See `docs/sdk.md` section 19.2.
enum OfflineText {
    /// Whether `text` is a lower-case canonical UUID: `8-4-4-4-12` hex with hyphens, no braces,
    /// no URN prefix, no upper case. The server accepts upper case too, but an SDK emits one
    /// spelling.
    static func isCanonicalUUID(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        guard bytes.count == 36 else { return false }
        for (index, byte) in bytes.enumerated() {
            if [8, 13, 18, 23].contains(index) {
                if byte != UInt8(ascii: "-") { return false }
            } else if !isLowerHex(byte) {
                return false
            }
        }
        return true
    }

    /// Whether `byte` is one of `0-9a-f`.
    static func isLowerHex(_ byte: UInt8) -> Bool {
        (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9"))
            || (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "f"))
    }

    /// The free-text rule: 1 ... `maxBytes` UTF-8 bytes, not whitespace-only (Unicode
    /// `White_Space`), and no character of the general categories Cc (control), Cf (format:
    /// bidi controls, zero-width characters, U+FEFF, U+00AD), Zl (U+2028) or Zp (U+2029).
    static func isValidFreeText(_ text: String, maxBytes: Int) -> Bool {
        let count = text.utf8.count
        guard count >= 1, count <= maxBytes else { return false }
        var hasVisible = false
        for scalar in text.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator:
                return false
            default:
                break
            }
            if !scalar.properties.isWhitespace { hasVisible = true }
        }
        return hasVisible
    }

    /// Whether `text` is a 43-character canonical base64url (no padding) encoding of exactly 32
    /// bytes: the nonce rule. "Canonical" rules out spare trailing bits, which a lenient
    /// decoder would drop and the server refuses.
    static func isCanonicalNonce(_ text: String) -> Bool {
        guard text.utf8.count == 43, let raw = Base64URL.decode(text), raw.count == 32 else { return false }
        return Base64URL.encode(raw) == text
    }

    /// Whether `text` is 64 lower-case hex characters: a SHA-256 digest as the bundle echoes it.
    static func isLowerHexDigest(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        return bytes.count == 64 && bytes.allSatisfy(isLowerHex)
    }
}
