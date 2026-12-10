import Foundation
import Testing

@testable import Tamga

/// `GET /v1/accounts/{accountId}/signing-keys`.
@Suite("Signing keys endpoint")
struct SigningKeysEndpointTests {
    /// A response shaped exactly like `signing_keys_response` builds it:
    /// `id` is the `kid`, `publicKey` is camelCase in an otherwise snake_case
    /// attribute bag, and `retired` is **absent** rather than null on the
    /// active key. The retired row is a pre-ML-DSA key whose private half the
    /// server has cleared: it still lists, and the client drops it, since no
    /// kid can be computed from it.
    static func body() throws -> String {
        let vectors = try MlDsaVectors.load()
        return """
        {"data":[
          {"type":"signing-keys","id":"\(vectors.key.kid)","attributes":{
            "algorithm":"ml_dsa_87",
            "publicKey":"\(vectors.key.publicKeySpkiB64)",
            "status":"active",
            "created":"2026-08-01T10:00:00Z"}},
          {"type":"signing-keys","id":"5f301887c15a1d3d","attributes":{
            "algorithm":"ecdsa_p384",
            "publicKey":"AAAA",
            "status":"retired",
            "created":"2025-01-01T10:00:00Z",
            "retired":"2026-08-01T10:00:00.500Z"}}
        ]}
        """
    }

    @Test("the request goes to the account's signing-keys collection")
    func requestPath() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: try Self.body())
        _ = try await TamgaClient.mocked(performer).listSigningKeys()

        let url = await performer.request(at: 0)?.url
        #expect(url?.path == "/v1/accounts/acct-123/signing-keys")
        #expect(await performer.request(at: 0)?.httpMethod == "GET")
    }

    /// `publicKey` has no underscore, so `convertFromSnakeCase` leaves it
    /// alone and the one camelCase field in a snake_case bag needs no custom
    /// `CodingKeys`. Asserted rather than assumed -- it is the field the whole
    /// feature depends on.
    @Test("the camelCase publicKey survives the snake-case decoder")
    func decodesTheKeySet() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: try Self.body())
        let keys = try await TamgaClient.mocked(performer).listSigningKeys()

        #expect(keys.count == 1)

        let vectors = try MlDsaVectors.load()
        let active = keys[0]
        #expect(active.kid == vectors.key.kid)
        #expect(active.algorithm == TamgaSigningKey.mlDsa87Algorithm)
        #expect(active.publicKey == vectors.key.publicKeySpkiB64)
        #expect(active.isUsableMlDsa87)
        #expect(active.status == "active")
        #expect(active.isRetired == false)
        #expect(active.retired == nil)
        #expect(active.created != nil)
        // The published id really is the derived one, on a body shaped like
        // the server's.
        #expect(active.keyIdIsSelfConsistent)
    }

    /// The served `id` is only a label: each kid is recomputed from the SPKI,
    /// and an entry whose label disagrees is dropped rather than trusted.
    @Test("an entry whose served id is not its SPKI's kid is dropped; a retired one is kept")
    func servedIdMustMatchTheKey() async throws {
        let vectors = try MlDsaVectors.load()
        let performer = MockPerformer()
        await performer.enqueue(body: """
        {"data":[
          {"type":"signing-keys","id":"0000000000000000","attributes":{
            "algorithm":"ml_dsa_87","publicKey":"\(vectors.key.publicKeySpkiB64)","status":"active"}},
          {"type":"signing-keys","id":"\(vectors.key.kid)","attributes":{
            "algorithm":"ml_dsa_87","publicKey":"\(vectors.key.publicKeySpkiB64)","status":"retired",
            "retired":"2026-08-01T10:00:00Z"}}
        ]}
        """)
        let keys = try await TamgaClient.mocked(performer).listSigningKeys()

        #expect(keys.map(\.kid) == [vectors.key.kid])
        #expect(keys.first?.isRetired == true)
        #expect(keys.first?.retired != nil)
    }

    /// The server always lists the account's current key, but an empty list
    /// must still decode rather than throw.
    @Test("an empty key set decodes as an empty array")
    func emptyKeySetDecodes() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: #"{"data":[]}"#)
        let keys = try await TamgaClient.mocked(performer).listSigningKeys()
        #expect(keys.isEmpty)
    }

    /// Only a served `"active"` with no `retired` date is live; a missing
    /// status is not assumed to be active.
    @Test("a fetched key is live only with status \"active\" and no retired date", arguments: [
        (#""status":"active""#, true),
        (#""status":"active","retired":"2026-08-01T10:00:00Z""#, false),
        (#""retired":"2026-08-01T10:00:00Z""#, false),
        ("", false),
        (#""status":"Active""#, false),
        (#""status":"retired""#, false)
    ])
    func fetchedKeyLiveness(extra: String, isLive: Bool) async throws {
        let vectors = try MlDsaVectors.load()
        let separator = extra.isEmpty ? "" : ","
        let performer = MockPerformer()
        await performer.enqueue(body: """
        {"data":[{"type":"signing-keys","id":"\(vectors.key.kid)","attributes":{
          "algorithm":"ml_dsa_87","publicKey":"\(vectors.key.publicKeySpkiB64)"\(separator)\(extra)}}]}
        """)
        let keys = try await TamgaClient.mocked(performer).listSigningKeys()

        #expect(keys.count == 1, "files and proofs still get every key")
        #expect(keys.first?.isLive == isLive, "\(extra)")
    }

    /// Every attribute is optional in the wire struct, so one unexpected
    /// omission drops that row rather than failing the whole list.
    @Test("a row missing its key is dropped instead of failing the list")
    func missingAttributesDropTheRow() async throws {
        let vectors = try MlDsaVectors.load()
        let performer = MockPerformer()
        await performer.enqueue(body: """
        {"data":[{"type":"signing-keys","id":"abc"},
          {"type":"signing-keys","id":"\(vectors.key.kid)","attributes":{
            "publicKey":"\(vectors.key.publicKeySpkiB64)"}}]}
        """)
        let keys = try await TamgaClient.mocked(performer).listSigningKeys()

        #expect(keys.count == 1)
        #expect(keys[0].kid == vectors.key.kid)
        // No algorithm is assumed for a row that does not name one, so it is not usable.
        #expect(keys[0].algorithm.isEmpty)
        #expect(!keys[0].isUsableMlDsa87)
    }

    /// The route needs `account.read`, which a licence token does not hold, so
    /// this is what an embedded client actually sees. Surfaced as an ordinary
    /// API error to match on, not swallowed.
    @Test("a licence-token 403 surfaces as an API error")
    func forbiddenSurfaces() async throws {
        let performer = MockPerformer()
        await performer.enqueue(
            status: 403,
            body: #"{"errors":[{"code":"FORBIDDEN","detail":"insufficient permissions"}]}"#)

        await #expect(throws: TamgaError.self) {
            _ = try await TamgaClient.mocked(performer).listSigningKeys()
        }
    }

    /// End to end: fetch a key set and verify a file against it without the
    /// caller ever computing an id by hand.
    @Test("a fetched key set feeds straight into offline verification")
    func fetchedKeysVerifyAFile() async throws {
        let fixture = try #require(MachineFileFixture.all.first { !$0.expired })
        let body = """
        {"data":[{"type":"signing-keys","id":"\(fixture.kid)","attributes":{
          "algorithm":"ml_dsa_87","publicKey":"\(fixture.publicKeyB64)",
          "status":"active","created":"2026-08-01T10:00:00Z"}}]}
        """

        let performer = MockPerformer()
        await performer.enqueue(body: body)
        let keys = try await TamgaClient.mocked(performer).listSigningKeys()

        let file = try MachineFile.parse(fixture.pem())
        let claims = try fixture.claims()
        let verified = try file.verifyWithClaims(
            signingKeys: keys, scheme: .mlDsa87Sign,
            licenseKey: fixture.licenseKey ?? "", fingerprint: fixture.fingerprint,
            now: claims.iat)

        #expect(verified.key.kid == fixture.kid)
    }
}
