import Testing

@testable import Tamga

@Suite("LicenseScheme")
struct LicenseSchemeTests {
    @Test("ML_DSA_87_SIGN maps to .mlDsa87Sign and round-trips")
    func mapsTheOnlyKnownWireValue() {
        #expect(LicenseScheme(wireValue: "ML_DSA_87_SIGN") == .mlDsa87Sign)
        #expect(LicenseScheme.mlDsa87Sign.rawValue == "ML_DSA_87_SIGN")
        #expect(LicenseScheme(rawValue: "ML_DSA_87_SIGN") == .mlDsa87Sign)
    }

    @Test("wireValue maps nil and empty string to .none")
    func mapsMissingValueToNone() {
        #expect(LicenseScheme(wireValue: nil) == .none)
        #expect(LicenseScheme(wireValue: "") == .none)
        #expect(LicenseScheme.none.rawValue.isEmpty)
    }

    @Test("a removed or future scheme is kept verbatim as .unknown, never as .none",
          arguments: ["ED25519_SIGN", "ECDSA_P256_SIGN", "ECDSA_P384_SIGN", "RSA_2048_PKCS1_SIGN",
                      "RSA_2048_JWT_RS256", "SOME_FUTURE_SCHEME"])
    func keepsUnrecognisedValues(wire: String) {
        let scheme = LicenseScheme(wireValue: wire)
        #expect(scheme == .unknown(wire))
        #expect(scheme.rawValue == wire)
        #expect(!scheme.isSupported)
    }

    @Test("only .none and .mlDsa87Sign are verifiable")
    func supportedSchemes() {
        #expect(LicenseScheme.none.isSupported)
        #expect(LicenseScheme.mlDsa87Sign.isSupported)
    }
}
