import Foundation

/// The `alg` of a licence or machine file. The server emits exactly two values,
/// for both file kinds:
///
/// | `alg` | payload |
/// |---|---|
/// | `base64+ml-dsa-87` | plain: base64 of the payload JSON |
/// | `aes-256-gcm+ml-dsa-87` | AES-256-GCM encrypted |
///
/// CRITICAL -- why this is an exact match and not a substring test. `alg` is
/// NOT covered by the signature -- the server signs `enc`'s string bytes and
/// nothing else -- so every byte of it is attacker-controlled on a file that
/// otherwise verifies. It is read only to branch on encryption; the signature
/// scheme is pinned to ML-DSA-87 by this SDK and never taken from the file. An
/// `ed25519`, `rsa-*`, `ecdsa-*` or `+v2` string comes from an older server and
/// is refused, with no fallback.
enum OfflineFileAlgorithm: String, Sendable {
    case plain = "base64+ml-dsa-87"
    case encrypted = "aes-256-gcm+ml-dsa-87"

    var isEncrypted: Bool { self == .encrypted }

    /// - Parameter kind: `"license"` or `"machine"`, for the error message only.
    /// - Throws: `TamgaCheckoutError.unsupportedAlgorithm` for anything but the
    ///   two exact strings.
    static func parse(_ alg: String, kind: String) throws -> OfflineFileAlgorithm {
        guard let algorithm = OfflineFileAlgorithm(rawValue: alg) else {
            throw TamgaCheckoutError.unsupportedAlgorithm(
                "Unsupported \(kind) file algorithm: '\(alg)'. Only '\(plain.rawValue)' and "
                    + "'\(encrypted.rawValue)' are accepted; any other algorithm comes from a server "
                    + "that predates ML-DSA-87 signing.")
        }
        return algorithm
    }
}
