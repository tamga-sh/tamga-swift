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
    /// `options` (the product pin, `requireEncrypted`, `requireExpiry`, the
    /// clock) apply to the licence, and the last three to the machine file as
    /// well. The machine file's scheme is the licence's own `scheme` (Ed25519 or
    /// none; the key-set path verifies Ed25519 only).
    ///
    /// `signingKeys` must be keys compiled into the app: see
    /// `TamgaClient.listSigningKeys()` for why a fetched set is not a trust
    /// anchor on a customer's machine.
    ///
    /// Set `options.now` to a trusted time: the system clock is under an
    /// offline user's control.
    public static func verifyLicenseAndMachine(
        licenseFile: String,
        machineFile: String,
        credentials: OfflineCredentials,
        signingKeys: [TamgaSigningKey],
        options: LicenseVerifyOptions = LicenseVerifyOptions()
    ) throws -> VerifiedLicenseAndMachine {
        // An empty fingerprint would switch the plain-file binding off.
        guard !credentials.fingerprint.isEmpty else { throw TamgaCheckoutError.fingerprintMismatch }

        let license = try LicenseFile.parse(licenseFile).verifyWithClaims(
            signingKeys: signingKeys, licenseKey: credentials.licenseKey, options: options)

        guard let scheme = LicenseScheme(rawValue: license.license.scheme ?? "") else {
            throw TamgaCheckoutError.unsupportedAlgorithm(
                "The license declares a signing scheme this SDK does not recognise.")
        }

        let machine = try MachineFile.parse(machineFile).verifyWithClaims(
            signingKeys: signingKeys, scheme: scheme, licenseKey: credentials.licenseKey,
            fingerprint: credentials.fingerprint,
            options: MachineVerifyOptions(
                requireEncrypted: options.requireEncrypted, requireExpiry: options.requireExpiry,
                expectedLicenseId: license.license.id, now: options.resolvedNow))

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
