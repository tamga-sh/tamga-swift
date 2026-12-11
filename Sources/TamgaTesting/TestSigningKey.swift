import Crypto
import Foundation
import Tamga

/// A throwaway ML-DSA-87 signing key for **tests only**.
///
/// Since the ML-DSA-87 release every Tamga signature carries a FIPS 204 context
/// string, so a test cannot sign its own licence files with a general-purpose
/// signature API. `TestSigningKey` signs the way the server does and builds the
/// signed artefacts (licence files, machine files, offline proofs, signed
/// validation replies) that this SDK's public verifiers accept. See the
/// `licenseFile`, `machineFile`, `offlineProof` and `signedValidationResponse`
/// builders.
///
/// > Warning: **Test-only.** Never embed a test key's public half in a shipped
/// > build: anyone could then mint licences your app would accept. Never use it
/// > with real customer data. It cannot import any other private key: a key
/// > comes from `init()` (random) or `init(seed:)` (a seed you chose for a
/// > reproducible fixture, which is *not* a secret and must not be a real one).
///
/// Signing is randomised (hedged), so two signatures over the same message
/// differ: verify what this produces, never compare signature bytes.
///
/// The private key never leaves the value: it is not exposed, and the
/// `description`, `debugDescription` and `dump` output show only the `kid`.
public struct TestSigningKey: Sendable {
    /// The raw seed length FIPS 204 defines for a key (`ξ`), in bytes.
    public static let seedLength = 32

    private let privateKey: MLDSA87.PrivateKey

    /// Generates a fresh random key pair.
    ///
    /// - Throws: `TestSignerError.keyGenerationFailed` if the platform's
    ///   crypto library cannot generate a key.
    public init() throws {
        do {
            privateKey = try MLDSA87.PrivateKey()
        } catch {
            throw TestSignerError.keyGenerationFailed
        }
    }

    /// Derives a key pair deterministically from a 32-byte FIPS 204 seed, so a
    /// fixture can keep one public key across runs.
    ///
    /// The seed is the whole private key. Use a throwaway constant; never a
    /// seed that protects anything real.
    ///
    /// - Throws: `TestSignerError.invalidArgument` unless `seed` is exactly
    ///   `seedLength` bytes.
    public init(seed: Data) throws {
        guard seed.count == Self.seedLength else {
            throw TestSignerError.invalidArgument(
                "an ML-DSA-87 seed is \(Self.seedLength) bytes, got \(seed.count)")
        }
        do {
            privateKey = try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil)
        } catch {
            throw TestSignerError.keyGenerationFailed
        }
    }

    /// Generates a fresh random key pair. Same as `init()`.
    public static func generate() throws -> TestSigningKey {
        try TestSigningKey()
    }

    /// The public key as the server publishes it: a 2614-byte ML-DSA-87
    /// `SubjectPublicKeyInfo` DER.
    public var publicKeySPKI: Data {
        Data(MlDsa87.spkiPrefix) + privateKey.publicKey.rawRepresentation
    }

    /// `publicKeySPKI` as standard base64, the form `TamgaSigningKey` and the
    /// `/signing-keys` endpoint use.
    public var publicKeyBase64: String {
        publicKeySPKI.base64EncodedString()
    }

    /// The key id: the first 8 bytes of SHA-384 over `publicKeySPKI`, as 16
    /// lower-case hex characters. The value a file's `kid` claim carries.
    public var kid: String {
        MlDsa87.keyId(forSPKI: publicKeySPKI)
    }

    /// This key as the verifier's `TamgaSigningKey`, live (`status` `active`).
    public var signingKey: TamgaSigningKey {
        signingKey(status: TamgaSigningKey.activeStatus)
    }

    /// This key as a `TamgaSigningKey` with an explicit `status`. Anything but
    /// `active` makes it verification-only, like a rotated-out key; it then
    /// carries a `retired` date, because both together decide `isLive`.
    public func signingKey(status: String) -> TamgaSigningKey {
        TamgaSigningKey(
            kid: kid,
            publicKey: publicKeyBase64,
            status: status,
            retired: status == TamgaSigningKey.activeStatus ? nil : Date())
    }

    /// Signs `message` with ML-DSA-87 (pure mode) under one of the four context
    /// strings Tamga defines.
    ///
    /// - Returns: the 4627-byte signature.
    public func sign(_ message: Data, context: TestSigningContext) throws -> Data {
        try sign(message, rawContext: context.bytes)
    }

    /// Signs `message` under an arbitrary FIPS 204 context, or with the empty
    /// context when `rawContext` is `nil`.
    ///
    /// For **negative tests only**: it produces signatures the SDK must reject
    /// (a licence signed as a machine file, a proof with no context). A context
    /// is at most 255 bytes.
    public func sign(_ message: Data, rawContext: Data?) throws -> Data {
        do {
            if let rawContext {
                return try privateKey.signature(for: message, context: rawContext)
            }
            return try privateKey.signature(for: message)
        } catch {
            throw TestSignerError.signingFailed
        }
    }
}

extension TestSigningKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "TestSigningKey(kid: \(kid))" }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: ["kid": kid], displayStyle: .struct)
    }
}
