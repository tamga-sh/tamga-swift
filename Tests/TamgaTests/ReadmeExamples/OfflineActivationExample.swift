// The code between the README-BEGIN and README-END markers is the README's "Offline activation"
// example, byte for byte (ReadmeTests asserts that). It lives here so it is compiled on every build:
// the README's examples must compile.

import Foundation
import Tamga

struct OfflineExampleInputs {
    let accountId: String
    let productId: String
    let licenseKey: String
    let embeddedPublicKeyBase64: String
    let hardwareFingerprint: HardwareFingerprint
    let stateDirectory: String
    let bundleText: String
}

func offlineActivationStart(
    _ inputs: OfflineExampleInputs, show: (String?) -> Void, unlock: (Int64?) -> Void
) throws -> VerifiedOffline {
let (accountId, productId, licenseKey) = (inputs.accountId, inputs.productId, inputs.licenseKey)
let (embeddedPublicKeyBase64, hardwareFingerprint) = (inputs.embeddedPublicKeyBase64, inputs.hardwareFingerprint)
let (stateDirectory, bundleText) = (inputs.stateDirectory, inputs.bundleText)
// README-BEGIN
// The account's signing keys, compiled into the build. Never fill this from a fetched key set.
let trustedKeys: [TamgaSigningKey] = [.mlDsa87(publicKey: embeddedPublicKeyBase64)]

let activator = try OfflineActivator(config: OfflineConfig(
    accountId: accountId, productId: productId, licenseKey: licenseKey,
    fingerprint: OfflineFingerprint(hardwareFingerprint),
    trustedKeys: trustedKeys,
    state: OfflineFileStateBackend(directory: stateDirectory),
    pageBaseURL: "https://console.example.com"))

// At every start look before you create: a request that is already waiting is shown again.
do {
    switch try activator.status().state {
    case .none, .tombstoned:
        // Show the URL as a QR code, or save request.fileBytes as request.fileName.
        show(try activator.createRequest(.activate).url)
    case .pending:
        show(try activator.pendingRequest().url)
    case .installed:
        // A few milliseconds (one ML-DSA-87 verification and two file verifications, hardware
        // dependent), uncached: call it at start-up and before a gated feature, not in a hot loop.
        unlock(try activator.verifyInstalled().bundle.expiresAt)
    }
} catch TamgaOfflineError.stateTampered {
    // The stored record does not open (damaged, or a different licence key or device). Starting a
    // new activation replaces it; the customer then gets a new bundle from the page.
    show(try activator.createRequest(.activate).url)
}

// Later, with the .tamga file the customer brought back:
let installed = try activator.importBundle(bundleText)
// README-END
return installed
}
