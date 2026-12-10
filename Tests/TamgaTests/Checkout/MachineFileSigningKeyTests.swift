import Foundation
import Testing

@testable import Tamga

/// Key-set verification of `.machine` files, driven by the server-issued
/// fixtures rather than by anything this repo encoded: the key set is built
/// from the public key the manifest publishes, the id is derived locally (SHA-384
/// over the SPKI DER), and it has to match the `kid` the server actually wrote
/// into the signed payload.
@Suite("MachineFile — signing-key selection")
struct MachineFileSigningKeyTests {
    static var mlDsaFixtures: [MachineFileFixture] {
        MachineFileFixture.all.filter { $0.licenseScheme == .mlDsa87Sign }
    }

    /// A parameterised suite over an empty argument list passes without
    /// asserting anything, so the partition is pinned.
    @Test("every fixture is an ML-DSA-87 fixture")
    func fixturePartitionIsComplete() {
        #expect(Self.mlDsaFixtures.count == 3)
        #expect(Self.mlDsaFixtures.count == MachineFileFixture.all.count)
    }

    /// The full loop against server bytes: publish → derive id → match claim →
    /// verify. Nothing in it is supplied by this repo except the derivation
    /// rule, which is the thing under test.
    @Test("an ML-DSA-87 machine file verifies against a key set built from the published key",
          arguments: mlDsaFixtures)
    func mlDsaFixtureVerifiesAgainstAKeySet(fixture: MachineFileFixture) throws {
        let file = try MachineFile.parse(fixture.pem())
        let key = TamgaSigningKey.mlDsa87(publicKey: fixture.publicKeyB64)
        let issuedAt = try fixture.claims().iat

        if fixture.expired {
            let error = checkoutError {
                _ = try file.verifyWithClaims(
                    signingKeys: [key], scheme: .mlDsa87Sign,
                    licenseKey: fixture.licenseKey ?? "", fingerprint: fixture.fingerprint,
                    now: issuedAt)
            }
            #expect(error?.caseName == "expired")
            return
        }

        let verified = try file.verifyWithClaims(
            signingKeys: [key], scheme: .mlDsa87Sign,
            licenseKey: fixture.licenseKey ?? "", fingerprint: fixture.fingerprint,
            now: issuedAt)

        #expect(verified.key.kid == fixture.kid)
        #expect(verified.claims.kid == fixture.kid)
        #expect(verified.machine.fingerprint == fixture.fingerprint)
        #expect(verified.machine.licenseId == fixture.licenseId)
        #expect(verified.machine.policyId == fixture.policyId)
    }

    /// An unset scheme means ML_DSA_87_SIGN server-side, so it must mean the
    /// same here rather than being refused.
    @Test("a .none scheme is treated as ML_DSA_87_SIGN, not refused", arguments: mlDsaFixtures)
    func noneSchemeIsAcceptedAsMlDsa87(fixture: MachineFileFixture) throws {
        let file = try MachineFile.parse(fixture.pem())
        let key = TamgaSigningKey.mlDsa87(publicKey: fixture.publicKeyB64)
        let issuedAt = try fixture.claims().iat

        do {
            let verified = try file.verifyWithClaims(
                signingKeys: [key], scheme: LicenseScheme.none,
                licenseKey: fixture.licenseKey ?? "", fingerprint: fixture.fingerprint,
                now: issuedAt)
            #expect(verified.key.kid == fixture.kid)
        } catch let error as TamgaCheckoutError {
            #expect(error.caseName == "expired")
        }
    }

    /// Refused before anything else is looked at, so the caller gets the real
    /// reason rather than a downstream symptom.
    @Test("a removed scheme is refused before key-set and alg checks")
    func removedSchemeRefusalPrecedesEverythingElse() throws {
        let fixture = try #require(Self.mlDsaFixtures.first)
        let file = try MachineFile.parse(fixture.pem())

        let error = checkoutError {
            _ = try file.verifyWithClaims(
                signingKeys: [], scheme: LicenseScheme(wireValue: "ED25519_SIGN"),
                licenseKey: "", fingerprint: fixture.fingerprint, now: 0)
        }
        #expect(error?.caseName == "schemeNotSupported")
    }

    @Test("a machine file signed by a key outside the set names that key",
          arguments: mlDsaFixtures)
    func unknownKeyIsReported(fixture: MachineFileFixture) throws {
        let file = try MachineFile.parse(fixture.pem())
        let stranger = TamgaSigningKey.mlDsa87(
            publicKey: TestMlDsaKey().spkiBase64)

        let error = signingKeyError {
            _ = try file.verifyWithClaims(
                signingKeys: [stranger], scheme: .mlDsa87Sign,
                licenseKey: fixture.licenseKey ?? "", fingerprint: fixture.fingerprint,
                now: 0)
        }
        #expect(error == .signatureVerificationFailed(available: [stranger.kid]))
    }

    /// On server bytes: the right key is present and the payload has been
    /// altered, and the failure names the key that was tried.
    @Test("a tampered machine file whose key IS held reports a failed signature",
          arguments: mlDsaFixtures)
    func tamperedFixtureIsNotMistakenForRotation(fixture: MachineFileFixture) throws {
        let tampered = try fixture.rewrapped(
            enc: MachineFileFixture.tampering(fixture.certificate().enc))
        let file = try MachineFile.parse(tampered)
        let key = TamgaSigningKey.mlDsa87(publicKey: fixture.publicKeyB64)

        let error = signingKeyError {
            _ = try file.verifyWithClaims(
                signingKeys: [key], scheme: .mlDsa87Sign,
                licenseKey: fixture.licenseKey ?? "", fingerprint: fixture.fingerprint,
                now: 0)
        }
        #expect(error == .signatureVerificationFailed(available: [fixture.kid]))
    }

    @Test("an empty key set is its own error for machine files too")
    func emptyKeySetIsItsOwnError() throws {
        let fixture = try #require(Self.mlDsaFixtures.first)
        let file = try MachineFile.parse(fixture.pem())

        let error = signingKeyError {
            _ = try file.verifyWithClaims(
                signingKeys: [], scheme: .mlDsa87Sign,
                licenseKey: fixture.licenseKey ?? "", fingerprint: fixture.fingerprint,
                now: 0)
        }
        #expect(error == .noUsableSigningKey(available: []))
    }

    /// The convenience form reads the system clock, and these fixtures carry a
    /// one-hour TTL that expired the day they were generated -- so it throwing
    /// `.expired` is the correct outcome and pins which clock it uses.
    @Test("verifyAndDecrypt(signingKeys:) uses the wall clock", arguments: mlDsaFixtures)
    func convenienceFormUsesTheWallClock(fixture: MachineFileFixture) throws {
        let file = try MachineFile.parse(fixture.pem())
        let key = TamgaSigningKey.mlDsa87(publicKey: fixture.publicKeyB64)

        let error = checkoutError {
            _ = try file.verifyAndDecrypt(
                signingKeys: [key], scheme: .mlDsa87Sign,
                licenseKey: fixture.licenseKey ?? "", fingerprint: fixture.fingerprint)
        }
        #expect(error?.caseName == "expired")
    }
}
