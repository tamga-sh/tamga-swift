import Foundation

/// The `.tamga` envelope and payload: `{enc, sig, alg}` around a signed JSON document. Parsing
/// reads structure only; nothing inside `enc` is decoded until a trusted key has vouched for its
/// exact bytes.
struct OfflineBundlePayload: Decodable {
    struct Resource: Decodable {
        let type: String
        let id: String
        let attributes: Attributes
    }

    struct Attributes: Decodable {
        let kind: String
        let accountId: String
        let productId: String
        let licenseId: String
        let machineId: String
        let fingerprint: String
        let requestNonce: String
        let requestDigest: String
        let licenseFile: String
        let machineFile: String

    }

    struct Meta: Decodable {
        let iat: Int64
        let exp: Int64?
        let jti: String
        let kid: String?
    }

    let data: Resource
    let meta: Meta

    /// The bundle kind, which `validateShape()` has already limited to activate and renew.
    var kind: OfflineRequestKind { OfflineRequestKind(rawValue: data.attributes.kind) ?? .activate }
}

enum OfflineBundle {
    static let header = "-----BEGIN TAMGA OFFLINE BUNDLE-----"
    static let footer = "-----END TAMGA OFFLINE BUNDLE-----"
    static let algorithm = "base64+ml-dsa-87"
    static let resourceType = "offline-bundles"
    /// A real bundle is 25 to 30 KB; the cap only stops a hostile file from being decoded whole.
    static let maxBytes = 1 << 20

    private static var snakeCaseDecoder: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return decoder
    }

    private struct Envelope: Decodable {
        let enc: String
        let sig: String
        let alg: String
    }

    /// Steps 1 to 3 of the import order: envelope, signature, then payload shape. Every failure
    /// is the bare `TamgaOfflineError.bundleInvalid`, so nothing about an unauthenticated file
    /// (its size, armour, `alg`, encoding or signer) can be probed.
    ///
    /// `liveOnly` restricts the signer to keys with status `active`: a bundle being imported is
    /// fresh. A bundle already installed may predate a key rotation, so verifying it accepts any
    /// key in the set.
    static func open(_ text: String, keys: [TamgaSigningKey], liveOnly: Bool) throws -> OfflineBundlePayload {
        guard text.utf8.count <= maxBytes, let body = armourBody(text),
              let envelopeJSON = Data(base64Encoded: body), StrictJSON.failure(envelopeJSON) == nil,
              let envelope = try? JSONDecoder().decode(Envelope.self, from: envelopeJSON),
              envelope.alg == algorithm,
              let signature = Data(base64Encoded: envelope.sig),
              verify(enc: envelope.enc, signature: signature, keys: keys, liveOnly: liveOnly),
              let payloadJSON = Data(base64Encoded: envelope.enc), StrictJSON.failure(payloadJSON) == nil,
              let payload = try? snakeCaseDecoder.decode(OfflineBundlePayload.self, from: payloadJSON),
              payload.validateShape()
        else {
            throw TamgaOfflineError.bundleInvalid
        }
        return payload
    }

    private static func verify(enc: String, signature: Data, keys: [TamgaSigningKey], liveOnly: Bool) -> Bool {
        let message = Data(enc.utf8)
        // The `kid` sits inside the signed bytes and cannot pick the key, so every key is tried.
        return keys.contains { key in
            guard key.isUsableMlDsa87, !liveOnly || key.isLive, let spki = key.publicKeyBytes else { return false }
            return MlDsa87.verify(publicKeySPKI: spki, message: message, signature: signature, context: .offlineBundle)
        }
    }

    /// The text between the armour lines with every ASCII whitespace byte removed (any wrapping
    /// is accepted: 64 columns, or one line like a `.lic`), or `nil` when the armour is wrong.
    private static func armourBody(_ text: String) -> String? {
        let bytes = Array(text.utf8)
        var start = 0
        var end = bytes.count
        while start < end, isAsciiWhitespace(bytes[start]) { start += 1 }
        while end > start, isAsciiWhitespace(bytes[end - 1]) { end -= 1 }
        let head = Array(header.utf8)
        let foot = Array(footer.utf8)
        guard end - start >= head.count + foot.count,
              bytes[start..<(start + head.count)].elementsEqual(head),
              bytes[(end - foot.count)..<end].elementsEqual(foot)
        else { return nil }
        let body = bytes[(start + head.count)..<(end - foot.count)].filter { !isAsciiWhitespace($0) }
        return String(bytes: body, encoding: .utf8)
    }

    private static func isAsciiWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0C || byte == 0x0D
    }
}

extension OfflineBundlePayload {
    /// What a bundle must carry whatever the device: the shape rules the issuer applies, checked
    /// again on read.
    func validateShape() -> Bool {
        let attributes = data.attributes
        guard data.type == OfflineBundle.resourceType,
              ConstantTime.equals(data.id, meta.jti), !data.id.isEmpty,
              meta.iat >= 0, meta.exp.map({ $0 > meta.iat }) ?? true,
              attributes.kind == OfflineRequestKind.activate.rawValue
                || attributes.kind == OfflineRequestKind.renew.rawValue,
              OfflineText.isCanonicalNonce(attributes.requestNonce),
              OfflineText.isLowerHexDigest(attributes.requestDigest)
        else { return false }
        let required = [attributes.accountId, attributes.productId, attributes.licenseId, attributes.machineId,
                        attributes.fingerprint, attributes.licenseFile, attributes.machineFile]
        return required.allSatisfy { !$0.isEmpty }
    }
}
