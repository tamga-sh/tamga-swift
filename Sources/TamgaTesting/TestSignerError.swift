import Foundation

/// Why `TamgaTesting` could not build something. **Test-only** API.
///
/// These are mistakes in the test, or a platform crypto failure; they are never
/// raised by verification, which reports its own `TamgaCheckoutError`.
public enum TestSignerError: Error, Equatable, Sendable, CustomStringConvertible {
    /// An argument the builder cannot honour, such as a seed that is not 32
    /// bytes or an encrypted file requested without the key to encrypt it.
    case invalidArgument(String)
    /// The platform crypto library could not produce a key.
    case keyGenerationFailed
    /// The platform crypto library refused to sign.
    case signingFailed
    /// AES-256-GCM sealing failed.
    case encryptionFailed
    /// A payload could not be encoded as JSON.
    case encodingFailed(String)

    public var description: String {
        switch self {
        case .invalidArgument(let reason): return "invalid argument: \(reason)"
        case .keyGenerationFailed: return "ML-DSA-87 key generation failed"
        case .signingFailed: return "ML-DSA-87 signing failed"
        case .encryptionFailed: return "AES-256-GCM encryption failed"
        case .encodingFailed(let reason): return "JSON encoding failed: \(reason)"
        }
    }
}
