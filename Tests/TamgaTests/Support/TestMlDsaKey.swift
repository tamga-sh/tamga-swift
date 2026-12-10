import Crypto
import Foundation

@testable import Tamga

/// A fresh ML-DSA-87 key pair for tests that need to sign. Signing is hedged
/// (randomised), so a test may only verify what this produces, never compare
/// signature bytes.
struct TestMlDsaKey: Sendable {
    let privateKey: MLDSA87.PrivateKey

    init() {
        do {
            privateKey = try MLDSA87.PrivateKey()
        } catch {
            fatalError("TestMlDsaKey: key generation failed: \(error)")
        }
    }

    /// The public key as the server publishes it: SPKI DER, 2614 bytes.
    var spki: Data { Data(MlDsa87.spkiPrefix) + privateKey.publicKey.rawRepresentation }

    var spkiBase64: String { spki.base64EncodedString() }

    var signingKey: TamgaSigningKey { .mlDsa87(publicKey: spkiBase64) }

    func signingKey(status: String) -> TamgaSigningKey {
        .mlDsa87(publicKey: spkiBase64, status: status)
    }

    func sign(_ message: Data, context: MlDsa87.Context) -> Data {
        do {
            return try privateKey.signature(for: message, context: context.bytes)
        } catch {
            fatalError("TestMlDsaKey: signing failed: \(error)")
        }
    }

    /// Signs with an arbitrary context (or none), for negative tests.
    func sign(_ message: Data, rawContext: Data?) -> Data {
        do {
            if let rawContext {
                return try privateKey.signature(for: message, context: rawContext)
            }
            return try privateKey.signature(for: message)
        } catch {
            fatalError("TestMlDsaKey: signing failed: \(error)")
        }
    }
}
