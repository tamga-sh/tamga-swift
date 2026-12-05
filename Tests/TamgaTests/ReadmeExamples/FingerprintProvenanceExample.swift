// The code between the README-BEGIN and README-END markers is the README's "Reading how the server
// rated a fingerprint" example, byte for byte (ReadmeTests asserts that). It lives here so it is
// compiled on every build: the README's examples must compile.

import Foundation
import Tamga

func readFingerprintRating(
    client: TamgaClient, machineId: String, licenseId: String
) async throws -> OffsetPage<Machine> {
// README-BEGIN
let machine = try await client.getMachine(machineId)
// "tamga-hw-v1" / "custom" / nil, then the source label, then the server's own rating.
print(machine.fingerprintScheme ?? "none", machine.fingerprintSource ?? "none",
      machine.fingerprintStrength.wireValue)
if machine.fingerprintBelowMinimum {
    // The policy asked for a stronger fingerprint than this machine has. Warn-only:
    // the machine is still activated and validates.
}

// The weak machines of one licence, whatever their policy says.
var options = ListMachinesOptions(licenseIds: [licenseId])
options.fingerprintStrengths = [.hardwareWeak, .osInstall, .custom, .unreported]
let weak = try await client.listMachines(options: options)
// README-END
return weak
}
