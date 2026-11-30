import Foundation

extension MachineFile {
    /// Everything that interprets the signed payload against the caller's
    /// expectations, after the signature and the decrypt have passed.
    func checkBinding(
        _ resource: JSONAPIResource<MachineAttributes>,
        claims: LicenseFileClaims,
        isPlain: Bool,
        credentials: OfflineCredentials,
        options: MachineVerifyOptions
    ) throws {
        // A plain file's fingerprint is only a signed claim: nothing in the
        // decrypt step ties it to this machine, so without this compare one
        // plain `.machine` file works on every machine. An encrypted file is
        // already bound, because the AES key is derived from the fingerprint.
        if isPlain, !credentials.fingerprint.isEmpty,
           !ConstantTime.equals(resource.attributes?.fingerprint ?? "", credentials.fingerprint) {
            throw TamgaCheckoutError.fingerprintMismatch
        }

        try OfflineChecks.checkTimes(
            claims: claims, now: options.resolvedNow, requireExpiry: options.requireExpiry)

        let machine = Machine.fromResource(resource)
        if let expected = options.expectedLicenseId, machine.licenseId != expected {
            throw TamgaCheckoutError.licenseMismatch(expected: expected, actual: machine.licenseId)
        }
        if let accepted = options.expectedPolicyIds {
            guard let policy = machine.policyId, accepted.contains(policy) else {
                throw TamgaCheckoutError.policyMismatch(
                    expected: accepted.sorted(), actual: machine.policyId)
            }
        }
    }
}
