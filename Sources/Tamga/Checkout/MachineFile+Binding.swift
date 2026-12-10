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
        // An empty fingerprint is a mismatch, never a way to skip the compare.
        if isPlain, credentials.fingerprint.isEmpty
            || !ConstantTime.equals(resource.attributes?.fingerprint ?? "", credentials.fingerprint) {
            throw TamgaCheckoutError.fingerprintMismatch
        }

        try OfflineChecks.checkTimes(
            claims: claims, now: options.resolvedNow, requireExpiry: options.requireExpiry)

        // `license_id` and `policy_id` are required on every verified machine file.
        // The server signs both (`MachineResource`, since 2026-09-06); a file issued
        // before then lacks them and is refused, so a cached older file must be
        // checked out again. Absent is a payload error, never a pass.
        let machine = Machine.fromResource(resource)
        guard machine.licenseId != nil else { throw Self.missingId("license_id") }
        guard machine.policyId != nil else { throw Self.missingId("policy_id") }
        if let expected = options.expectedLicenseId {
            guard let actual = machine.licenseId else { throw Self.missingId("license_id") }
            guard actual == expected else {
                throw TamgaCheckoutError.licenseMismatch(expected: expected, actual: actual)
            }
        }
        if let accepted = options.expectedPolicyIds {
            guard let policy = machine.policyId else { throw Self.missingId("policy_id") }
            guard accepted.contains(policy) else {
                throw TamgaCheckoutError.policyMismatch(expected: accepted.sorted(), actual: policy)
            }
        }
    }

    private static func missingId(_ name: String) -> TamgaCheckoutError {
        .offlineFileFormat("Machine file payload is missing the signed '\(name)'.")
    }
}
