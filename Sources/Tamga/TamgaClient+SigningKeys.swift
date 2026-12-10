import Foundation

/// The account's published signing keys.
extension TamgaClient {
    /// Reads `GET /v1/accounts/{accountId}/signing-keys`.
    ///
    /// **Trust anchor rule -- read this before using the result to verify
    /// anything.** A key set fetched at runtime is only trustworthy in a backend
    /// you control. An application installed on a customer's machine or site
    /// must verify only against keys compiled into its build, and must never
    /// merge fetched keys into that set: merging lets a rogue host, a
    /// TLS-intercepting proxy or an edited config inject the attacker's own key
    /// and sign any licence. Handle rotation by shipping the new public key in a
    /// release *before* rotating, and keep retired keys in the set. This method
    /// is for vendor tooling and backends -- the place that holds an admin token
    /// and decides which keys the apps it ships will trust.
    ///
    /// Every key the account has held, current and retired, newest first
    /// (`ORDER BY created_at DESC, kid ASC` -- `signing_keys.rs:56-62`).
    /// Retired keys are included by design: a client holding a file signed
    /// before the last rotation needs the key that signed it, and its only
    /// other options are to fail verification or to accept any key, the second
    /// of which defeats signing entirely.
    ///
    /// Only public halves come back. `PublishedSigningKey` has no field for a
    /// private key, so one cannot leak through this route even if the query
    /// were changed to select it.
    ///
    /// **Not reachable with a licence-key credential.** The route requires
    /// `account.read` (`accounts/policy.rs:16-18`), and
    /// `Role::LicenseToken` -- what a `License`/`Basic license:` credential
    /// resolves to (`shared/auth/context.rs:43`,
    /// `shared/auth/license_lookup.rs:90`) -- does not hold it
    /// (`shared/authz/mod.rs:236-261`). An embedded client authenticating with
    /// a licence key gets `403`. There is no second route that returns the same
    /// resource under a permission it does hold, unlike `getPolicy(_:)` and
    /// `getLicensePolicy(_:)`.
    ///
    /// That is not fatal to key rotation, because a key set must not arrive over
    /// the wire at the app: build `TamgaSigningKey.mlDsa87(publicKey:)` values
    /// from keys compiled into the build -- obtained, if you like, by a build
    /// step or a server of your own using an admin token -- and pass those to
    /// `LicenseFile.verifyWithClaims(signingKeys:licenseKey:now:)`. An offline
    /// verifier that only works while it has a network is not offline.
    ///
    /// Every account publishes its active key from creation, so the set is
    /// never empty on a current server. `algorithm` is `ml_dsa_87` and
    /// `publicKey` the standard base64 of the 2614-byte ML-DSA-87 SPKI DER.
    ///
    /// Each entry's `kid` is computed from its SPKI (the first 8 bytes of
    /// SHA-384, lower-case hex), and an entry whose served `id` differs is
    /// dropped, as is one whose key is not an ML-DSA-87 SPKI -- including keys
    /// the account held before the server moved to ML-DSA-87, which verify
    /// nothing.
    public func listSigningKeys() async throws -> [TamgaSigningKey] {
        let data = try await transport.getJSON(["signing-keys"])
        let envelope = try Self.decode(ListEnvelope<SigningKeyAttributes>.self, from: data)
        return envelope.data.compactMap(TamgaSigningKey.fromResource)
    }
}

/// The JSON:API `attributes` bag for a signing-key resource.
///
/// Snake_case struct with exactly one camelCase field: `public_key` is renamed
/// to `publicKey` (`accounts/serializer.rs:108-111`) and nothing else in the
/// bag is. The shared decoder's `convertFromSnakeCase` leaves a key with no
/// underscore in it untouched, so both spellings land on `publicKey` and no
/// per-type `CodingKeys` is needed -- but do not generalise the casing.
///
/// Every field is optional here even though the server declares them
/// non-optional, so one unexpected omission degrades to `nil` rather than
/// failing the whole list decode.
struct SigningKeyAttributes: Decodable {
    let algorithm: String?
    let publicKey: String?
    let status: String?
    let created: Date?
    let retired: Date?
}

extension TamgaSigningKey {
    /// The key, or `nil` when the served `id` is not the kid computed from the
    /// served SPKI (`SigningKeyResource` sets `id: k.kid`, so on a genuine
    /// server the two always agree).
    static func fromResource(_ resource: JSONAPIResource<SigningKeyAttributes>) -> TamgaSigningKey? {
        let attrs = resource.attributes
        guard let publicKey = attrs?.publicKey,
              let computed = TamgaSigningKey.keyId(forPublicKey: publicKey),
              computed == resource.id else { return nil }
        return TamgaSigningKey(
            kid: computed,
            // A missing algorithm is not assumed to be ML-DSA-87: such a key is
            // kept for display and never used to verify anything.
            algorithm: attrs?.algorithm ?? "",
            publicKey: publicKey,
            // A missing status stays empty, which is not live: only a served
            // "active" makes a fetched key usable for signed replies.
            status: attrs?.status ?? "",
            created: attrs?.created,
            retired: attrs?.retired
        )
    }
}
