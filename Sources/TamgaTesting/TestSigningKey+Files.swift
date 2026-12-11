import Foundation
import Tamga

/// The AES-256-GCM key material of an encrypted machine file, for **tests only**:
/// the licence key (HKDF input) and the machine fingerprint (HKDF `info`).
public struct TestMachineKeyMaterial: Sendable, Equatable {
    public var licenseKey: String
    public var fingerprint: String

    public init(licenseKey: String, fingerprint: String) {
        self.licenseKey = licenseKey
        self.fingerprint = fingerprint
    }
}

extension TestSigningKey {
    /// Builds a signed `.lic` file, as the server would send it, for **tests
    /// only**.
    ///
    /// - Parameters:
    ///   - payload: the licence to sign. Defaults to a minimal valid licence.
    ///   - encrypted: `true` for `aes-256-gcm+ml-dsa-87`, with the AES key
    ///     derived from `payload.key` the way the verifier derives it from the
    ///     licence key it holds; `false` for `base64+ml-dsa-87`.
    /// - Returns: the PEM text (`-----BEGIN LICENSE FILE-----`).
    /// - Throws: `TestSignerError.invalidArgument` when `encrypted` is set and
    ///   `payload.key` is `nil`.
    public func licenseFile(_ payload: TestLicensePayload = TestLicensePayload(), encrypted: Bool = false) throws
        -> String {
        if encrypted && payload.key == nil {
            throw TestSignerError.invalidArgument("an encrypted licence file needs payload.key")
        }
        return try licenseFile(
            rawPayload: payload.json(signedBy: self),
            encryptedWithLicenseKey: encrypted ? payload.key : nil)
    }

    /// Builds a signed `.lic` file around JSON you supply, byte for byte.
    ///
    /// For payloads the typed form cannot express (malformed or hostile ones).
    /// With `encryptedWithLicenseKey` the file is `aes-256-gcm+ml-dsa-87`,
    /// otherwise `base64+ml-dsa-87`.
    public func licenseFile(rawPayload: Data, encryptedWithLicenseKey licenseKey: String? = nil) throws -> String {
        let enc: String
        if let licenseKey {
            let sealed = try TestSeal.seal(
                rawPayload, key: Hkdf.deriveLicenseFileKey(licenseKey: licenseKey))
            // `base64(nonce || ciphertext || tag)`, one buffer.
            enc = (sealed.nonce + sealed.ciphertext + sealed.tag).base64EncodedString()
        } else {
            enc = rawPayload.base64EncodedString()
        }
        return try TestPEM.wrap(
            enc: enc, signature: sign(Data(enc.utf8), context: .licenseFile),
            encrypted: licenseKey != nil, kind: .license)
    }

    /// Builds a signed `.machine` file, as the server would send it, for **tests
    /// only**.
    ///
    /// - Parameters:
    ///   - payload: the machine to sign. Defaults to a minimal valid machine.
    ///   - licenseKey: when set the file is `aes-256-gcm+ml-dsa-87`, with the AES
    ///     key derived from this licence key and `payload.fingerprint`; when
    ///     `nil` it is `base64+ml-dsa-87`.
    /// - Returns: the PEM text (`-----BEGIN MACHINE FILE-----`).
    public func machineFile(
        _ payload: TestMachinePayload = TestMachinePayload(), encryptedWithLicenseKey licenseKey: String? = nil
    ) throws -> String {
        try machineFile(
            rawPayload: payload.json(signedBy: self),
            encryptedWith: licenseKey.map {
                TestMachineKeyMaterial(licenseKey: $0, fingerprint: payload.fingerprint)
            })
    }

    /// Builds a signed `.machine` file around JSON you supply, byte for byte.
    /// With `encryptedWith` the file is `aes-256-gcm+ml-dsa-87`.
    public func machineFile(rawPayload: Data, encryptedWith material: TestMachineKeyMaterial? = nil) throws
        -> String {
        let enc: String
        if let material {
            let sealed = try TestSeal.seal(
                rawPayload,
                key: Hkdf.deriveMachineFileKey(licenseKey: material.licenseKey, fingerprint: material.fingerprint))
            // `"<nonce_b64>.<ciphertext||tag b64>"`: two separately encoded halves.
            enc = sealed.nonce.base64EncodedString() + "."
                + (sealed.ciphertext + sealed.tag).base64EncodedString()
        } else {
            enc = rawPayload.base64EncodedString()
        }
        return try TestPEM.wrap(
            enc: enc, signature: sign(Data(enc.utf8), context: .machineFile),
            encrypted: material != nil, kind: .machine)
    }
}

/// The AES-GCM seal, split into the three parts the two framings assemble.
enum TestSeal {
    struct Parts {
        let nonce: Data
        let ciphertext: Data
        let tag: Data
    }

    static func seal(_ plaintext: Data, key: Data) throws -> Parts {
        var generator = SystemRandomNumberGenerator()
        let nonce = Data((0..<AesGcmCipher.nonceLength).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
        do {
            let sealed = try AesGcmCipher.seal(key: key, nonce: nonce, plaintext: plaintext)
            return Parts(nonce: nonce, ciphertext: sealed.ciphertext, tag: sealed.tag)
        } catch {
            throw TestSignerError.encryptionFailed
        }
    }
}

/// The PEM envelope `{enc, sig, alg}` the two file kinds share.
enum TestPEM {
    enum Kind {
        case license
        case machine

        var label: String {
            switch self {
            case .license: return "LICENSE FILE"
            case .machine: return "MACHINE FILE"
            }
        }
    }

    private struct Certificate: Encodable {
        let enc: String
        let sig: String
        let alg: String
    }

    static func wrap(enc: String, signature: Data, encrypted: Bool, kind: Kind) throws -> String {
        let alg = encrypted ? "aes-256-gcm+ml-dsa-87" : "base64+ml-dsa-87"
        let json = try TestJSON.encode(Certificate(enc: enc, sig: signature.base64EncodedString(), alg: alg))
        return "-----BEGIN \(kind.label)-----\n\(json.base64EncodedString())\n-----END \(kind.label)-----"
    }
}
