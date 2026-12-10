import Foundation

/// How old an offline proof may be. A required argument with no default, so a
/// caller has to decide: "unlimited" is a choice, not an omission, and is the
/// only way to switch the age check off. A negative `seconds` is refused with
/// `TamgaCheckoutError.invalidArgument`.
public enum ProofMaxAge: Equatable, Sendable {
    case unlimited
    case seconds(Int64)
}

/// What the verifier of an offline proof expects it to be bound to.
public struct ProofV3Expectation: Equatable, Sendable {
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

/// An offline proof v3 that verified.
public struct VerifiedProofV3: Sendable {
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

private struct ProofV3License: Decodable {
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

private struct ProofV3Payload: Decodable {
    struct Account: Decodable { let id: String }
    struct Machine: Decodable { let id: String, fingerprint: String }
    let version: Int
    let iat: Int64
    let kid: String
    let account: Account
    let license: ProofV3License
    let machine: Machine
    let dataset: JSONValue

    private enum CodingKeys: String, CodingKey {
        case version = "v", iat, kid, account, license, machine, dataset
    }
}

/// Offline proof verification (air-gapped liveness), the `meta.proof` of
/// `TamgaClient.generateOfflineProof`.
public enum MachineProof {
    /// The only proof version this SDK accepts.
    public static let versionPrefixV3 = "v3."

    /// Verifies an offline proof v3, in this order:
    ///
    /// 0. `now` within 0...9999-12-31 and a non-negative `maxAge`
    ///    (`.invalidArgument`);
    /// 1. the format, `v3.<payload>.<signature>`, both base64url without
    ///    padding, the signature exactly 4627 bytes;
    /// 2. the ML-DSA-87 signature (context `tamga/offline-proof/v3`) over the
    ///    ASCII bytes of the middle segment, with any key of `signingKeys` --
    ///    **before** anything is decoded;
    /// 3. decode, and `v == 3`;
    /// 4. account, machine and fingerprint equal `expected`'s (`.proofMismatch`);
    /// 5. the licence and product, when `expected` names them
    ///    (`.licenseMismatch`, `.productMismatch`);
    /// 6. `license.suspended` (`.licenseSuspended`);
    /// 7. `iat` more than 60 seconds ahead of `now` (`.proofNotYetValid`);
    /// 8. `now - iat > maxAge` (`.proofTooOld`);
    /// 9. the dataset, when `expected` carries one.
    ///
    /// Every key is tried in step 2 because the payload's `kid` is unverified
    /// until a key has passed; trying all of them gives the same result as
    /// trying the named key first.
    ///
    /// `signingKeys` must be keys compiled into your build; see
    /// `TamgaClient.listSigningKeys()`.
    public static func verifyV3(
        _ proof: String,
        signingKeys: [TamgaSigningKey],
        expected: ProofV3Expectation,
        maxAge: ProofMaxAge,
        now: Int64
    ) throws -> VerifiedProofV3 {
        try OfflineChecks.validateClock(now)
        if case .seconds(let limit) = maxAge, limit < 0 {
            throw TamgaCheckoutError.invalidArgument("The offline proof maxAge \(limit) is negative.")
        }
        let segments = proof.split(separator: ".", omittingEmptySubsequences: false)
        guard segments.count == 3, segments[0] + "." == versionPrefixV3[...] else {
            throw TamgaCheckoutError.unsupportedAlgorithm(
                "Unrecognized offline proof format: expected 'v3.<payload>.<signature>'.")
        }
        let payloadSegment = String(segments[1])
        let signature = Base64URL.decode(String(segments[2])).flatMap {
            $0.count == MlDsa87.signatureLength ? $0 : nil
        }
        try verifySignature(Data(payloadSegment.utf8), signature: signature, signingKeys: signingKeys)

        guard let rawPayload = Base64URL.decode(payloadSegment) else {
            throw TamgaCheckoutError.offlineFileFormat("Offline proof payload is not valid base64url.")
        }
        let payload: ProofV3Payload
        do {
            try StrictJSON.validate(rawPayload)
            payload = try JSONDecoder().decode(ProofV3Payload.self, from: rawPayload)
        } catch {
            throw TamgaCheckoutError.offlineFileFormat("Offline proof payload JSON is malformed: \(error)")
        }
        guard payload.version == 3 else {
            throw TamgaCheckoutError.unsupportedAlgorithm("Unsupported offline proof version \(payload.version).")
        }

        try check(payload, against: expected, maxAge: maxAge, now: now)
        return VerifiedProofV3(
            issuedAt: payload.iat, keyId: payload.kid, accountId: payload.account.id,
            licenseId: payload.license.id, policyId: payload.license.policyId,
            productId: payload.license.productId, licenseStatus: payload.license.status,
            licenseExpiry: payload.license.expiry, suspended: payload.license.suspended,
            machineId: payload.machine.id, fingerprint: payload.machine.fingerprint,
            dataset: payload.dataset, rawPayload: rawPayload)
    }

    /// A `nil` signature (not base64url, or not 4627 bytes) fails exactly like
    /// one that does not verify.
    private static func verifySignature(
        _ message: Data, signature: Data?, signingKeys: [TamgaSigningKey]
    ) throws {
        let usable = signingKeys.compactMap { key -> (kid: String, spki: Data)? in
            guard key.isUsableMlDsa87, let spki = key.publicKeyBytes else { return nil }
            return (key.kid, spki)
        }
        guard !usable.isEmpty else {
            throw TamgaSigningKeyError.noUsableSigningKey(available: signingKeys.map(\.kid))
        }
        guard let signature, usable.contains(where: {
            MlDsa87.verify(publicKeySPKI: $0.spki, message: message, signature: signature, context: .offlineProof)
        }) else {
            throw TamgaSigningKeyError.signatureVerificationFailed(available: usable.map(\.kid))
        }
    }

    private static func check(
        _ payload: ProofV3Payload, against expected: ProofV3Expectation,
        maxAge: ProofMaxAge, now: Int64
    ) throws {
        guard payload.account.id == expected.accountId else {
            throw TamgaCheckoutError.proofMismatch("account")
        }
        guard payload.machine.id == expected.machineId else {
            throw TamgaCheckoutError.proofMismatch("machine")
        }
        guard ConstantTime.equals(payload.machine.fingerprint, expected.fingerprint) else {
            throw TamgaCheckoutError.proofMismatch("fingerprint")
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
        // `now - limit` cannot overflow: both are validated non-negative.
        if case .seconds(let limit) = maxAge, payload.iat < now - limit {
            throw TamgaCheckoutError.proofTooOld(issuedAt: payload.iat)
        }
        if let dataset = expected.dataset, dataset != payload.dataset {
            throw TamgaCheckoutError.proofMismatch("dataset")
        }
    }
}
