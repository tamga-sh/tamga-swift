// The code between the README-BEGIN and README-END markers is the README's
// "Secure integration checklist" example, byte for byte (ReadmeTests asserts
// that). It lives here so it is compiled on every build: the README's examples
// must compile.

// README-BEGIN
import Foundation
import Tamga

// 1. Keys compiled into your build, never fetched at runtime. Keep retired keys
//    in the list and ship a new key in a release *before* the account rotates.
//    `publicKey` is the account's `mlDsa87PublicKey`: base64 of the 2614-byte SPKI.
let embeddedKeys = [
    TamgaSigningKey.mlDsa87(publicKey: "MIIKMjALBglghkgBZQMEAxMDggohAB6tz1Jz1EEh...")
]

// The product this app is. One account signs every product with one key set,
// so a file or reply for another product verifies unless you say which one you are.
let myProductId = "01936f3e-0000-7000-8000-00000000d001"

// 2. Offline: the licence file and its machine file, as a pair, with a trusted clock.
func verifyOffline(
    licenseFile: String, machineFile: String, licenseKey: String,
    fingerprint: String, trustedNow: Int64
) throws -> VerifiedLicenseAndMachine {
    try TamgaOffline.verifyLicenseAndMachine(
        licenseFile: licenseFile,
        machineFile: machineFile,
        credentials: OfflineCredentials(licenseKey: licenseKey, fingerprint: fingerprint),
        signingKeys: embeddedKeys,
        options: LicenseVerifyOptions(
            expectedProductId: myProductId,
            requireEncrypted: true,
            requireExpiry: true,
            requiredEntitlements: ["EXPORT"],   // 5. signed entitlements, never `included`
            now: trustedNow
        )
    )
}

// 3 and 4. Online: a product-pinned client that insists on signed replies.
func makeClient(accountId: String, licenseKey: String) -> TamgaClient {
    TamgaClient(
        accountId: accountId,
        auth: .licenseKey(licenseKey),
        productId: myProductId,
        responseSigning: ResponseSigning(keySet: embeddedKeys, require: true)
    )
}

func activate(_ client: TamgaClient, licenseId: String, fingerprint: String) async throws {
    do {
        let activation = try await client.activateMachine(
            CreateMachineOptions(fingerprint: fingerprint, licenseId: licenseId))
        print("activated machine \(activation.machine.id)")
    } catch let TamgaError.activationRejected(code, _) {
        // Any verdict but VALID (and HEARTBEAT_NOT_STARTED): the machine was deleted again.
        print("not activated: \(code.wireValue)")
    } catch let TamgaError.activationRollbackFailed(code, _, rollbackError) {
        // Rejected, and deleting the machine failed too: it still holds a seat.
        print("not activated: \(code.wireValue); delete it yourself: \(rollbackError)")
    }
}

// 6. Offline proof v3: put a fresh nonce of your own in the dataset, and bound the age.
func verifyProof(
    _ proof: String, expectedNonce: String, machine: ProofV3Expectation, trustedNow: Int64
) throws -> VerifiedProofV3 {
    var expected = machine
    expected.productId = myProductId
    expected.dataset = .object(["nonce": .string(expectedNonce)])
    return try MachineProof.verifyV3(
        proof, signingKeys: embeddedKeys, expected: expected,
        maxAge: .seconds(300), now: trustedNow)
}
// README-END
