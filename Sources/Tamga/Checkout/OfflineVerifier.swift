import Foundation

/// A `.lic` and the `.machine` file paired with it, both verified.
public struct VerifiedLicenseAndMachine: Sendable {
    public let license: VerifiedLicenseFile
    public let machine: VerifiedMachineFile
}

/// The recommended single entry point for offline verification.
public enum TamgaOffline {
    /// Verifies a licence file and a machine file **as a pair**.
    ///
    /// Each file verifies on its own, but that proves little: both are signed
    /// by the account's one key set, so a machine file issued for another
    /// customer's licence, or another policy, is genuine and still must not
    /// unlock this one. On top of the individual checks this requires:
    ///
    /// - `machine.licenseId == license.id`, else `.licenseMismatch`
    ///   (a machine file that does not carry the id fails closed);
    /// - `machine.policyId == license.policyId`, else `.policyMismatch`;
    /// - the machine file's fingerprint is `fingerprint`
    ///   (`.fingerprintMismatch`);
    /// - both files encrypted, when `options.requireEncrypted` is set.
    ///
    /// `options` (including the product pin) apply to the licence;
    /// `machineOptions` to the machine file. The machine file's scheme is the
    /// licence's own `scheme` (Ed25519 or none; the key-set path verifies
    /// Ed25519 only).
    ///
    /// `signingKeys` must be keys compiled into the app: see
    /// `TamgaClient.listSigningKeys()` for why a fetched set is not a trust
    /// anchor on a customer's machine.
    ///
    /// - Parameter now: unix seconds. Pass a trusted time, not necessarily the
    ///   system clock, which an offline user controls.
    public static func verifyLicenseAndMachine(
        licenseFile: String,
        machineFile: String,
        licenseKey: String,
        fingerprint: String,
        signingKeys: [TamgaSigningKey],
        now: Int64,
        options: LicenseVerifyOptions = LicenseVerifyOptions(),
        machineOptions: MachineVerifyOptions = MachineVerifyOptions()
    ) throws -> VerifiedLicenseAndMachine {
        // An empty fingerprint would switch the plain-file binding off.
        guard !fingerprint.isEmpty else { throw TamgaCheckoutError.fingerprintMismatch }

        let license = try LicenseFile.parse(licenseFile).verifyWithClaims(
            signingKeys: signingKeys, licenseKey: licenseKey, now: now, options: options)

        guard let scheme = LicenseScheme(rawValue: license.license.scheme ?? "") else {
            throw TamgaCheckoutError.unsupportedAlgorithm(
                "The license declares a signing scheme this SDK does not recognise.")
        }

        var effective = machineOptions
        effective.requireEncrypted = machineOptions.requireEncrypted || options.requireEncrypted
        effective.expectedLicenseId = machineOptions.expectedLicenseId ?? license.license.id
        let machine = try MachineFile.parse(machineFile).verifyWithClaims(
            signingKeys: signingKeys, scheme: scheme, licenseKey: licenseKey,
            fingerprint: fingerprint, now: now, options: effective)

        guard machine.machine.licenseId == license.license.id else {
            throw TamgaCheckoutError.licenseMismatch(
                expected: license.license.id, actual: machine.machine.licenseId)
        }
        guard let policyId = license.license.policyId, machine.machine.policyId == policyId else {
            throw TamgaCheckoutError.policyMismatch(
                expected: license.license.policyId.map { [$0] } ?? [],
                actual: machine.machine.policyId)
        }
        return VerifiedLicenseAndMachine(license: license, machine: machine)
    }
}
