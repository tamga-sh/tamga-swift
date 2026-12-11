// The code between the README-BEGIN and README-END markers is the README's
// "Testing your integration" example, byte for byte (ReadmeExampleTests asserts
// that), so the example is compiled and run on every build.

// README-BEGIN
import Tamga
import TamgaTesting
import Testing

@Test("the app accepts a licence file its tests signed themselves")
func appAcceptsATestSignedLicenceFile() throws {
    // A throwaway key. Its public half goes into the code under test as the
    // trusted key set; it must never reach a shipped build.
    let signer = try TestSigningKey()
    let trustedKeys = [signer.signingKey]

    // A minimal valid licence, with one field overridden.
    let payload = TestLicensePayload(key: "TEST-KEY", entitlements: ["EXPORT"])
    let pem = try signer.licenseFile(payload, encrypted: true)

    let verified = try LicenseFile.parse(pem).verifyWithClaims(
        signingKeys: trustedKeys, licenseKey: "TEST-KEY", now: payload.claims.issuedAt)
    #expect(verified.license.entitlements == ["EXPORT"])
}
// README-END
