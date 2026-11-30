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

        // TODO-MACH-IDS (contract B1, deferred by the owner on 2026-12-01): the ids
        // are required only when an expectation names them, and by the pair
        // helper. A stand-alone verify without expectations tolerates their
        // absence because every server-issued `.machine` fixture in this repo
        // lacks them. Once those fixtures are regenerated with `license_id` and
        // `policy_id`, require both here unconditionally.
        let machine = Machine.fromResource(resource)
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
