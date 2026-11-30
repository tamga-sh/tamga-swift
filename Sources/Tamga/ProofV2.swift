import Crypto
import Foundation

/// How old an offline proof may be. A required argument with no default, so a
/// caller has to decide: "unlimited" is a choice, not an omission.
public enum ProofMaxAge: Equatable, Sendable {
    case unlimited
    case seconds(Int64)
}

/// What the verifier of an offline proof expects it to be bound to.
public struct ProofV2Expectation: Equatable, Sendable {
    public var accountId: String
    public var machineId: String
    public var fingerprint: String
    /// Require the proof to be for this licence, when set.
    public var licenseId: String?
    /// Require the proof to be for this product, when set. Set it: the key set
    /// is shared by every product of the account.
    public var productId: String?
    /// Require the signed `dataset` to deep-equal this value, when set. Put a
    /// fresh verifier nonce in the dataset you ask the server to sign, and
    /// compare it here, so a captured proof cannot be replayed.
    public var dataset: JSONValue?

    public init(
        accountId: String,
        machineId: String,
        fingerprint: String,
        licenseId: String? = nil,
        productId: String? = nil,
        dataset: JSONValue? = nil
    ) {
        self.accountId = accountId
        self.machineId = machineId
        self.fingerprint = fingerprint
        self.licenseId = licenseId
        self.productId = productId
        self.dataset = dataset
    }
}

/// An offline proof v2 that verified.
public struct VerifiedProofV2: Sendable {
    public let issuedAt: Int64
    public let keyId: String
    public let accountId: String
    public let licenseId: String
    public let policyId: String
    public let productId: String
    public let licenseStatus: String
    /// The licence's `expiry` as the server wrote it (RFC 3339), if any.
    public let licenseExpiry: String?
    public let suspended: Bool
    public let machineId: String
    public let fingerprint: String
    public let dataset: JSONValue
    /// The JSON the signature covers, byte for byte.
    public let rawPayload: Data
}

private struct ProofV2License: Decodable {
    let id: String
    let policyId: String
    let productId: String
    let status: String
    let expiry: String?
    let suspended: Bool

    private enum CodingKeys: String, CodingKey {
        case id, status, expiry, suspended
        case policyId = "policy_id", productId = "product_id"
    }
}

private struct ProofV2Payload: Decodable {
    struct Account: Decodable { let id: String }
    struct Machine: Decodable { let id: String, fingerprint: String }
    let version: Int
    let iat: Int64
    let kid: String
    let account: Account
    let license: ProofV2License
    let machine: Machine
    let dataset: JSONValue

    private enum CodingKeys: String, CodingKey {
        case version = "v", iat, kid, account, license, machine, dataset
    }
}

extension MachineProof {
    public static let versionPrefixV2 = "v2."

    /// Verifies an offline proof v2 (`meta.proof_v2` of
    /// `generateOfflineProof`), in this order:
    ///
    /// 1. the format, `v2.<payload>.<signature>`, both base64url without padding;
    /// 2. the Ed25519 signature over the ASCII bytes of the middle segment, with
    ///    any key of `signingKeys` -- **before** anything is decoded;
    /// 3. decode, and `v == 2`;
    /// 4. account, machine and fingerprint equal `expected`'s
    ///    (`.proofBindingMismatch`, `.fingerprintMismatch`);
    /// 5. the licence and product, when `expected` names them
    ///    (`.licenseMismatch`, `.productMismatch`);
    /// 6. `license.suspended` (`.licenseSuspended`);
    /// 7. `iat` more than 60 seconds ahead of `now` (`.proofNotYetValid`);
    /// 8. `now - iat > maxAge` (`.proofTooOld`);
    /// 9. the dataset, when `expected` carries one.
    ///
    /// Unlike the v1x0 proof (`verify(publicKeyDER:accountId:machineId:fingerprint:dataset:)`,
    /// deprecated: it carries no time and no licence or product binding, so a
    /// proof stays valid forever for anyone who captured it), a v2 proof is
    /// bound to a licence and a moment.
    ///
    /// `signingKeys` must be keys compiled into your build; see
    /// `TamgaClient.listSigningKeys()`.
    public static func verifyV2(
        _ proof: String,
        signingKeys: [TamgaSigningKey],
        expected: ProofV2Expectation,
        maxAge: ProofMaxAge,
        now: Int64
    ) throws -> VerifiedProofV2 {
        let segments = proof.split(separator: ".", omittingEmptySubsequences: false)
        guard segments.count == 3, segments[0] + "." == versionPrefixV2[...] else {
            throw TamgaCheckoutError.unsupportedAlgorithm(
                "Unrecognized offline proof format: expected 'v2.<payload>.<signature>'.")
        }
        let payloadSegment = String(segments[1])
        guard let signature = Base64URL.decode(String(segments[2])), signature.count == 64 else {
            throw TamgaCheckoutError.signatureVerificationFailed
        }

        try verifySignature(Data(payloadSegment.utf8), signature: signature, signingKeys: signingKeys)

        guard let rawPayload = Base64URL.decode(payloadSegment) else {
            throw TamgaCheckoutError.offlineFileFormat("Offline proof payload is not valid base64url.")
        }
        let payload: ProofV2Payload
        do {
            payload = try JSONDecoder().decode(ProofV2Payload.self, from: rawPayload)
        } catch {
            throw TamgaCheckoutError.offlineFileFormat("Offline proof payload JSON is malformed.")
        }
        guard payload.version == 2 else {
            throw TamgaCheckoutError.unsupportedAlgorithm("Unsupported offline proof version \(payload.version).")
        }

        try check(payload, against: expected, maxAge: maxAge, now: now)
        return VerifiedProofV2(
            issuedAt: payload.iat, keyId: payload.kid, accountId: payload.account.id,
            licenseId: payload.license.id, policyId: payload.license.policyId,
            productId: payload.license.productId, licenseStatus: payload.license.status,
            licenseExpiry: payload.license.expiry, suspended: payload.license.suspended,
            machineId: payload.machine.id, fingerprint: payload.machine.fingerprint,
            dataset: payload.dataset, rawPayload: rawPayload)
    }

    private static func verifySignature(
        _ message: Data, signature: Data, signingKeys: [TamgaSigningKey]
    ) throws {
        let usable = signingKeys.compactMap { key -> Data? in
            key.algorithm == TamgaSigningKey.ed25519Algorithm ? key.publicKeyBytes : nil
        }
        guard !usable.isEmpty else {
            throw TamgaSigningKeyError.noUsableSigningKey(available: signingKeys.map(\.kid))
        }
        guard usable.contains(where: {
            Ed25519.verify(publicKey: $0, message: message, signature: signature)
        }) else {
            throw TamgaCheckoutError.signatureVerificationFailed
        }
    }

    private static func check(
        _ payload: ProofV2Payload, against expected: ProofV2Expectation,
        maxAge: ProofMaxAge, now: Int64
    ) throws {
        guard payload.account.id == expected.accountId else {
            throw TamgaCheckoutError.proofBindingMismatch("account")
        }
        guard payload.machine.id == expected.machineId else {
            throw TamgaCheckoutError.proofBindingMismatch("machine")
        }
        guard ConstantTime.equals(payload.machine.fingerprint, expected.fingerprint) else {
            throw TamgaCheckoutError.fingerprintMismatch
        }
        if let licenseId = expected.licenseId, payload.license.id != licenseId {
            throw TamgaCheckoutError.licenseMismatch(expected: licenseId, actual: payload.license.id)
        }
        if let productId = expected.productId, payload.license.productId != productId {
            throw TamgaCheckoutError.productMismatch(
                expected: productId, actual: payload.license.productId)
        }
        if payload.license.suspended {
            throw TamgaCheckoutError.licenseSuspended(
                License(
                    id: payload.license.id, key: nil, suspended: true,
                    expiry: payload.license.expiry.flatMap { ISO8601DateFormatter().date(from: $0) },
                    lastValidatedAt: nil, lastCheckInAt: nil, metadata: nil,
                    status: payload.license.status, policyId: payload.license.policyId,
                    productId: payload.license.productId),
                LicenseFileClaims(iat: payload.iat, exp: nil, jti: "", kid: payload.kid))
        }
        if payload.iat > now + LicenseFile.clockSkewToleranceSeconds {
            throw TamgaCheckoutError.proofNotYetValid(issuedAt: payload.iat)
        }
        if case .seconds(let limit) = maxAge, now - payload.iat > limit {
            throw TamgaCheckoutError.proofTooOld(issuedAt: payload.iat)
        }
        if let dataset = expected.dataset, dataset != payload.dataset {
            throw TamgaCheckoutError.proofBindingMismatch("dataset")
        }
    }
}

/// base64url without padding, the encoding of both proof segments.
enum Base64URL {
    static func decode(_ text: String) -> Data? {
        guard !text.isEmpty,
              text.utf8.allSatisfy({ $0 == 0x2D || $0 == 0x5F || ($0 >= 0x30 && $0 <= 0x39)
                  || ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) })
        else { return nil }
        var standard = text.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        standard += String(repeating: "=", count: (4 - standard.count % 4) % 4)
        return Data(base64Encoded: standard)
    }

    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
