// The code between the README-BEGIN and README-END markers is the README's "Machine fingerprints"
// example, byte for byte (ReadmeTests asserts that). It lives here so it is compiled on every build:
// the README's examples must compile.

import Foundation
import Tamga

func activateWithHardwareFingerprint(
    client: TamgaClient, accountUUID: String, licenseId: String
) async throws -> (ActivationResult, HardwareFingerprintDetector) {
// README-BEGIN
// Off the main actor: detect() reads files or calls IOKit and blocks until they return.
let fingerprint = try await Task.detached {
    try HardwareFingerprintDetector(namespace: accountUUID).detect()
}.value

// Writes metadata.fingerprint = {scheme, source, strength}; other metadata keys pass through.
let options = CreateMachineOptions(hardwareFingerprint: fingerprint, licenseId: licenseId)
let activation = try await client.activateMachine(options)

// Keep fingerprint.source.label in your config and pin it from then on.
let pinned = HardwareFingerprintDetector(namespace: accountUUID).sources([fingerprint.source])
// README-END
return (activation, pinned)
}
