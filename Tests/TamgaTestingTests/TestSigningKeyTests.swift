import Crypto
import Foundation
import Tamga
import TamgaTesting
import Testing

@Suite("TestSigningKey")
struct TestSigningKeyTests {
    private struct SeedVector: Decodable {
        let seedHex: String
        let publicKeySpkiB64: String
        let kid: String

        static func load() throws -> SeedVector {
            guard let url = Bundle.module.url(forResource: "seed-vector", withExtension: "json") else {
                throw TestSignerError.invalidArgument("seed-vector.json is missing from the test bundle")
            }
            let decoder = JSONDecoder()
            decoder.keyDecodingStrategy = .convertFromSnakeCase
            return try decoder.decode(SeedVector.self, from: Data(contentsOf: url))
        }

        var seed: Data {
            Data(stride(from: 0, to: seedHex.count, by: 2).compactMap {
                let start = seedHex.index(seedHex.startIndex, offsetBy: $0)
                return UInt8(seedHex[start..<seedHex.index(start, offsetBy: 2)], radix: 16)
            })
        }
    }

    @Test("a generated key publishes a 2614-byte SPKI, its base64, and the SDK's own key id")
    func generatedKeyShape() throws {
        let key = try TestSigningKey.generate()
        #expect(key.publicKeySPKI.count == 2614)
        #expect(key.publicKeySPKI.prefix(22).map { String(format: "%02x", $0) }.joined()
            == "30820a32300b060960864801650304031303820a2100")
        #expect(Data(base64Encoded: key.publicKeyBase64) == key.publicKeySPKI)
        #expect(key.kid.count == 16)
        #expect(key.kid == TamgaSigningKey.keyId(forPublicKey: key.publicKeyBase64))
        #expect(key.signingKey.keyIdIsSelfConsistent)
        #expect(key.signingKey.isLive)
    }

    @Test("two generated keys differ")
    func generatedKeysDiffer() throws {
        #expect(try TestSigningKey().kid != TestSigningKey().kid)
    }

    @Test("a seed derives the key the independent generator derived from it")
    func seedKnownAnswer() throws {
        let vector = try SeedVector.load()
        let key = try TestSigningKey(seed: vector.seed)
        #expect(vector.seed.count == TestSigningKey.seedLength)
        #expect(key.publicKeyBase64 == vector.publicKeySpkiB64)
        #expect(key.kid == vector.kid)
    }

    @Test("the same seed gives the same public key, another seed another")
    func seedIsDeterministic() throws {
        let seed = Data(repeating: 7, count: TestSigningKey.seedLength)
        #expect(try TestSigningKey(seed: seed).publicKeySPKI == TestSigningKey(seed: seed).publicKeySPKI)
        #expect(try TestSigningKey(seed: seed).kid != TestSigningKey(seed: Data(repeating: 8, count: 32)).kid)
    }

    @Test("a seed of the wrong length is refused", arguments: [0, 16, 31, 33, 64])
    func badSeedLength(length: Int) {
        #expect(throws: TestSignerError.self) { try TestSigningKey(seed: Data(count: length)) }
    }

    @Test("sign produces a 4627-byte signature that only its own context verifies")
    func signBindsTheContext() throws {
        let key = try TestSigningKey()
        let message = Data("hello".utf8)
        let publicKey = try MLDSA87.PublicKey(rawRepresentation: key.publicKeySPKI.suffix(2592))
        for context in TestSigningContext.allCases {
            let signature = try key.sign(message, context: context)
            #expect(signature.count == 4627)
            for other in TestSigningContext.allCases {
                #expect(publicKey.isValidSignature(signature, for: message, context: other.bytes) == (other == context))
            }
            #expect(!publicKey.isValidSignature(signature, for: message))
        }
    }

    @Test("a raw context, or none, signs for negative tests")
    func rawContext() throws {
        let key = try TestSigningKey()
        let message = Data("m".utf8)
        let publicKey = try MLDSA87.PublicKey(rawRepresentation: key.publicKeySPKI.suffix(2592))
        #expect(publicKey.isValidSignature(try key.sign(message, rawContext: nil), for: message))
        #expect(publicKey.isValidSignature(
            try key.sign(message, rawContext: Data("x".utf8)), for: message, context: Data("x".utf8)))
        #expect(throws: TestSignerError.signingFailed) {
            try key.sign(message, rawContext: Data(count: 256))
        }
    }

    @Test("signing is randomised: two signatures over one message differ")
    func signingIsHedged() throws {
        let key = try TestSigningKey()
        let message = Data("m".utf8)
        #expect(try key.sign(message, context: .licenseFile) != key.sign(message, context: .licenseFile))
    }

    @Test("the context strings are the SDK's five wire contexts")
    func contextStrings() {
        #expect(TestSigningContext.allCases.map(\.string) == [
            "tamga/license-file/v1", "tamga/machine-file/v1", "tamga/offline-proof/v3",
            "tamga/validation-response/v1", "tamga/offline-bundle/v1"
        ])
    }

    @Test("every context the SDK verifies with has a test counterpart, with the same string")
    func contextsMatchTheVerifier() {
        // `MlDsa87` is package-scoped: visible to this in-package test, not to an integrator.
        #expect(TestSigningContext.allCases.map(\.string) == MlDsa87.Context.allCases.map(\.string))
    }

    @Test("no description or dump of a key shows key material")
    func keyMaterialIsNotPrinted() throws {
        let vector = try SeedVector.load()
        let key = try TestSigningKey(seed: vector.seed)
        var dumped = ""
        dump(key, to: &dumped)
        let texts = [key.description, key.debugDescription, "\(key)", String(reflecting: key), dumped]
        for text in texts {
            #expect(text.contains(key.kid))
            #expect(!text.contains(vector.seedHex))
            #expect(!text.contains(vector.seed.base64EncodedString()))
            #expect(!text.contains(String(vector.publicKeySpkiB64.prefix(40))))
        }
    }

    @Test("a retired signing key is not live, and the key set marks rotated keys retired")
    func keySetStatuses() throws {
        let current = try TestSigningKey()
        let old = try TestSigningKey()
        let set = TestSigningKey.keySet(current: current, retired: [old])
        #expect(set.map(\.kid) == [current.kid, old.kid])
        #expect(set.map(\.isLive) == [true, false])
        #expect(set.allSatisfy { $0.keyIdIsSelfConsistent })
        #expect(TestSigningKey.keySet(current: current).count == 1)
    }
}
