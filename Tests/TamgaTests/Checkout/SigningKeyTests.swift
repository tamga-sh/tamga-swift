import Crypto
import Foundation
import Testing

@testable import Tamga

/// `TamgaSigningKey`, and above all the derivation of a `kid` from a public
/// key -- the one rule key selection rests on.
@Suite("TamgaSigningKey")
struct SigningKeyTests {
    // MARK: - The key-id rule, against bytes this repo did not produce

    /// Every `kid` the server wrote into a machine file reproduces from the
    /// fixture's own published public key.
    @Test("a server fixture's kid reproduces from its own public key", arguments: MachineFileFixture.all)
    func keyIdMatchesEveryFixture(fixture: MachineFileFixture) {
        #expect(TamgaSigningKey.keyId(forPublicKey: fixture.publicKeyB64) == fixture.kid)
    }

    @Test("the shared vector key's kid reproduces: SHA-384 over the SPKI DER, first 8 bytes, hex")
    func keyIdMatchesTheVector() throws {
        let vectors = try MlDsaVectors.load()
        #expect(TamgaSigningKey.keyId(forPublicKey: vectors.key.publicKeySpkiB64) == vectors.key.kid)
        #expect(vectors.key.kid == "b3ff80b967190625")
    }

    /// The likely misreadings: hashing the base64 text, hashing only the raw
    /// 2592-byte key, or using SHA-256. Each yields a plausible 16-hex id, so
    /// only a comparison says which rule was used.
    @Test("the kid hashes the decoded SPKI DER, not the text, not the raw key, not with SHA-256")
    func keyIdUsesTheRightPreimageAndHash() throws {
        let vectors = try MlDsaVectors.load()
        let text = vectors.key.publicKeySpkiB64
        let der = try #require(Data(base64Encoded: text))
        func hex<D: Sequence>(_ digest: D) -> String where D.Element == UInt8 {
            digest.prefix(8).map { String(format: "%02x", $0) }.joined()
        }
        #expect(hex(SHA384.hash(data: der)) == vectors.key.kid)
        #expect(hex(SHA384.hash(data: Data(text.utf8))) != vectors.key.kid)
        #expect(hex(SHA384.hash(data: der.dropFirst(MlDsa87.spkiPrefix.count))) != vectors.key.kid)
        #expect(hex(SHA256.hash(data: der)) != vectors.key.kid)
    }

    @Test("a kid is sixteen lowercase hex characters")
    func keyIdIsEightBytesOfHex() throws {
        let kid = try #require(TamgaSigningKey.keyId(forPublicKey: TestMlDsaKey().spkiBase64))
        #expect(kid.count == 16)
        #expect(kid.allSatisfy { $0.isHexDigit && !$0.isUppercase })
    }

    @Test("different keys get different ids")
    func keyIdDiffersPerKey() {
        #expect(TestMlDsaKey().signingKey.kid != TestMlDsaKey().signingKey.kid)
    }

    /// No id is derived for something that is not an ML-DSA-87 SPKI: a wrong
    /// prefix, a wrong length, the raw key without its prefix, an Ed25519 or
    /// P-384 key, or text that is not base64.
    @Test("keyId is nil for anything but a well-formed ML-DSA-87 SPKI")
    func keyIdRefusesOtherKeys() throws {
        let spki = TestMlDsaKey().spki
        var wrongPrefix = spki
        wrongPrefix[5] ^= 0x01
        let candidates: [String] = [
            "", "not base64 !!", "AQAg/HkMCKUVnpDfZAVDWheJo2UmA6fiBHTUDgCFC0g=",
            Data(spki.dropFirst(MlDsa87.spkiPrefix.count)).base64EncodedString(),
            Data(spki.dropLast()).base64EncodedString(),
            (spki + Data([0])).base64EncodedString(),
            wrongPrefix.base64EncodedString()
        ]
        for candidate in candidates {
            #expect(TamgaSigningKey.keyId(forPublicKey: candidate) == nil, "\(candidate.prefix(16))")
            #expect(TamgaSigningKey.mlDsa87(publicKey: candidate).isUsableMlDsa87 == false)
        }
    }

    // MARK: - The model

    @Test("mlDsa87(publicKey:) derives the kid rather than being told it")
    func factoryDerivesTheKid() throws {
        let vectors = try MlDsaVectors.load()
        let key = TamgaSigningKey.mlDsa87(publicKey: vectors.key.publicKeySpkiB64)

        #expect(key.kid == vectors.key.kid)
        #expect(key.algorithm == TamgaSigningKey.mlDsa87Algorithm)
        #expect(key.algorithm == "ml_dsa_87")
        #expect(key.status == TamgaSigningKey.activeStatus)
        #expect(key.isRetired == false)
        #expect(key.keyIdIsSelfConsistent)
        #expect(key.isUsableMlDsa87)
    }

    @Test("a key whose published id disagrees with its own bytes says so")
    func selfConsistencyIsCheckable() {
        let honest = TestMlDsaKey().signingKey
        let mislabelled = TamgaSigningKey(kid: "0000000000000000", publicKey: honest.publicKey)

        #expect(honest.keyIdIsSelfConsistent)
        #expect(mislabelled.keyIdIsSelfConsistent == false)
        #expect(mislabelled.computedKeyId == honest.kid)
    }

    @Test("a key of another algorithm is not usable, even with ML-DSA bytes")
    func otherAlgorithmIsNotUsable() {
        let bytes = TestMlDsaKey().spkiBase64
        #expect(TamgaSigningKey(kid: "k", algorithm: "ecdsa_p384", publicKey: bytes).isUsableMlDsa87 == false)
        #expect(TamgaSigningKey(kid: "k", algorithm: "", publicKey: bytes).isUsableMlDsa87 == false)
    }

    @Test("publicKeyBytes decodes the published base64, and is nil for anything else")
    func publicKeyBytesDecodes() throws {
        let bytes = try #require(TestMlDsaKey().signingKey.publicKeyBytes)
        #expect(bytes.count == MlDsa87.spkiLength)
        #expect(TamgaSigningKey.mlDsa87(publicKey: "not base64 !!").publicKeyBytes == nil)
    }

    @Test("a retired key reports itself retired")
    func retiredKeyIsFlagged() {
        let retired = TamgaSigningKey(
            kid: "abc", publicKey: "AAAA", status: TamgaSigningKey.retiredStatus,
            created: Date(timeIntervalSince1970: 1), retired: Date(timeIntervalSince1970: 2)
        )
        #expect(retired.isRetired)
        #expect(retired.retired != nil)
    }

    // MARK: - Error rendering

    @Test("each signing-key error renders its own distinguishable message")
    func errorsRenderDistinctly() {
        let failed = TamgaSigningKeyError.signatureVerificationFailed(available: ["aaaa", "bbbb"])
        let noneUsable = TamgaSigningKeyError.noUsableSigningKey(available: [])

        #expect(failed.errorDescription
            == "Signature verification failed under every key in the set (tried: aaaa, bbbb).")
        #expect(noneUsable.errorDescription?.contains("empty") == true)

        let noneUsableWithEntries = TamgaSigningKeyError.noUsableSigningKey(available: ["old-1"])
        #expect(noneUsableWithEntries.errorDescription?.contains("old-1") == true)
    }

    @Test("a retired date makes a key retired, whatever its status says")
    func retiredDateMeansRetired() {
        let spki = TestMlDsaKey().spkiBase64
        let dated = TamgaSigningKey(
            kid: "k", algorithm: TamgaSigningKey.mlDsa87Algorithm, publicKey: spki,
            status: TamgaSigningKey.activeStatus, created: nil, retired: Date(timeIntervalSince1970: 0))
        #expect(dated.isRetired)
        #expect(!dated.isLive)
        #expect(TamgaSigningKey.mlDsa87(publicKey: spki, status: TamgaSigningKey.retiredStatus).isRetired)
    }

    /// An allowlist: only exactly "active" with no retired date is live.
    @Test("only status exactly \"active\" with no retired date is live", arguments: [
        ("active", true), ("retired", false), ("", false), ("Active", false), ("ACTIVE", false),
        (" active", false), ("suspended", false)
    ])
    func liveIsAnAllowlist(status: String, isLive: Bool) {
        let key = TamgaSigningKey.mlDsa87(publicKey: TestMlDsaKey().spkiBase64, status: status)
        #expect(key.isLive == isLive, "\(status.debugDescription)")
        #expect(key.isRetired == !isLive)
    }

    @Test("a pinned key built with the default status is live")
    func pinnedKeyIsLive() {
        #expect(TamgaSigningKey.mlDsa87(publicKey: TestMlDsaKey().spkiBase64).isLive)
        #expect(TamgaSigningKey(kid: "k", publicKey: TestMlDsaKey().spkiBase64).isLive)
    }
}
