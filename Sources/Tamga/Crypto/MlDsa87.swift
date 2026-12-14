import Crypto
import Foundation

/// ML-DSA-87 (FIPS 204, pure mode) signature verification -- the only
/// asymmetric signature Tamga produces or accepts.
///
/// Backed by swift-crypto's `MLDSA87`, which is CryptoKit's own type on Apple
/// platforms (macOS / iOS 26 and later, hence the package's deployment target)
/// and swift-crypto's BoringSSL implementation on Linux. One spelling, one code
/// path, on every platform this package builds for.
///
/// (Not to be confused with `MLDSA87`, the library type this wraps: this enum
/// owns the Tamga wire rules around it -- the SPKI shape, the signature length,
/// the context strings and the key id.)
///
/// `package` access, not internal: the test-only `TamgaTesting` target signs with the
/// same prefix, context strings and key-id rule the verifier uses, so the two cannot
/// drift apart. Nothing here is public API.
package enum MlDsa87 {
    /// The fixed DER header of an ML-DSA-87 `SubjectPublicKeyInfo`:
    /// `SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.19 }, BIT STRING }`,
    /// lengths included. Every valid key starts with exactly these 22 bytes.
    package static let spkiPrefix: [UInt8] = [
        0x30, 0x82, 0x0A, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48,
        0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0A, 0x21, 0x00
    ]
    /// The raw FIPS 204 public key that follows the prefix.
    static let rawPublicKeyLength = 2592
    /// The whole SPKI DER: prefix plus raw key.
    static let spkiLength = 2614
    /// Every ML-DSA-87 signature is exactly this long.
    static let signatureLength = 4627

    /// The FIPS 204 context string (`ctx`) of each signed format.
    ///
    /// One account key signs every format, so each signature is bound to its
    /// format: a machine-file signature never verifies as a licence file, an
    /// offline proof, a validation response or an offline bundle, even over identical bytes. The
    /// verifier picks the context from what it set out to verify -- the method
    /// that was called, a certificate's `BEGIN` label -- and never from anything
    /// inside the signed payload.
    package enum Context: Sendable, CaseIterable {
        case licenseFile
        case machineFile
        case offlineProof
        case validationResponse
        /// An offline activation bundle (`.tamga`). Signed by the account's key
        /// over the `enc` string of its `{enc, sig, alg}` envelope.
        case offlineBundle

        /// The ASCII string, passed as its raw bytes with no terminator.
        package var string: String {
            switch self {
            case .licenseFile: return "tamga/license-file/v1"
            case .machineFile: return "tamga/machine-file/v1"
            case .offlineProof: return "tamga/offline-proof/v3"
            case .validationResponse: return "tamga/validation-response/v1"
            case .offlineBundle: return "tamga/offline-bundle/v1"
            }
        }

        package var bytes: Data { Data(string.utf8) }
    }

    /// The 2592-byte raw key inside an ML-DSA-87 SPKI, or `nil` when `spki` is
    /// not exactly the 2614-byte structure with the fixed prefix. Nothing else
    /// is accepted: no PEM, no raw key, no other algorithm's SPKI.
    static func rawPublicKey(fromSPKI spki: Data) -> Data? {
        guard spki.count == spkiLength, spki.prefix(spkiPrefix.count).elementsEqual(spkiPrefix) else {
            return nil
        }
        return Data(spki.suffix(rawPublicKeyLength))
    }

    /// Verifies `signature` over `message` under `context`. Returns `false`
    /// (never throws) for a malformed key, a signature of the wrong length and a
    /// failed verification alike; every caller fails closed on `false`.
    static func verify(publicKeySPKI: Data, message: Data, signature: Data, context: Context) -> Bool {
        guard signature.count == signatureLength,
              let raw = rawPublicKey(fromSPKI: publicKeySPKI),
              let key = try? MLDSA87.PublicKey(rawRepresentation: raw)
        else {
            return false
        }
        return key.isValidSignature(signature, for: message, context: context.bytes)
    }

    /// The key id: the first 8 bytes of SHA-384 over the full SPKI DER bytes,
    /// lowercase hex (16 characters). Not over the base64 text, and not over the
    /// raw key.
    package static func keyId(forSPKI spki: Data) -> String {
        SHA384.hash(data: spki)
            .prefix(8)
            .map { String(format: "%02x", $0) }
            .joined()
    }
}
