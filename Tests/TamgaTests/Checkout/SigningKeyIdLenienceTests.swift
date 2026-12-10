import Crypto
import Foundation
import Testing

@testable import Tamga

/// Key selection never reads a `kid`: not the payload's claim, and not a
/// caller-supplied label, for deciding whether a file verifies.
@Suite("Signing-key ids are not consulted")
struct SigningKeyIdLenienceTests {
    typealias Keypair = SigningKeySelectionTests.Keypair

    static func plainLicense(signedBy signer: Keypair, claimingKid kid: String? = nil) -> String {
        SigningKeySelectionTests.plainLicense(signedBy: signer, claimingKid: kid)
    }

    static let issuedAt = SigningKeySelectionTests.issuedAt

    /// A file signed by a mislabelled key verifies, and -- the part the old
    /// name for this test got wrong -- **not because of the derived-id match**.
    /// No `kid` is consulted at all on this path. `SigningKeySelection.resolve`
    /// tries every candidate against the signature first and returns on the
    /// first that passes, so the claim is never read. Mutating the lookup to
    /// the served id alone leaves this green.
    @Test("a mislabelled key verifies a genuine file without any kid being read")
    func mislabelledKeyVerifiesWithoutConsultingTheClaim() throws {
        let signer = Keypair()
        let file = try LicenseFile.parse(Self.plainLicense(signedBy: signer))
        let mislabelled = TamgaSigningKey(kid: "0000000000000000", publicKey: signer.publishedPublicKey)

        let verified = try file.verifyWithClaims(
            signingKeys: [mislabelled], licenseKey: "K", now: Self.issuedAt)
        #expect(verified.key.kid == "0000000000000000")
        #expect(verified.key.keyIdIsSelfConsistent == false)

        // And the same holds when the claim names something no key answers to.
        let claimingNothing = try LicenseFile.parse(
            Self.plainLicense(signedBy: signer, claimingKid: "ffffffffffffffff"))
        let stillVerifies = try claimingNothing.verifyWithClaims(
            signingKeys: [mislabelled], licenseKey: "K", now: Self.issuedAt)
        #expect(stillVerifies.key.kid == "0000000000000000")
    }

    /// A failed verification is one error whatever the payload's `kid` claim
    /// says: the claim is never read, so it cannot pick a label either.
    @Test("the payload's kid claim never changes the failure",
          arguments: ["derived", "served", "cccccccccccccccc"])
    func claimNeverChangesTheFailure(claim: String) throws {
        let signer = Keypair()
        let other = Keypair()
        let mislabelled = TamgaSigningKey(kid: "0000000000000000",
                                          publicKey: signer.publishedPublicKey)
        let claimed: String? = switch claim {
        case "derived": mislabelled.computedKeyId
        case "served": mislabelled.kid
        default: claim
        }

        let forged = try LicenseFile.parse(Self.plainLicense(signedBy: other, claimingKid: claimed))
        let error = signingKeyError {
            _ = try forged.verifyWithClaims(
                signingKeys: [mislabelled], licenseKey: "K", now: Self.issuedAt)
        }
        #expect(error == .signatureVerificationFailed(available: ["0000000000000000"]))
    }
}
