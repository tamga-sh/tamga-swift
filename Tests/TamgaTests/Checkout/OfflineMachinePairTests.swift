import Foundation
import Testing

@testable import Tamga

@Suite("Offline verification: machine files and the pair helper")
struct OfflineMachinePairTests {
    static let now = SignedFileBuilder.issuedAt + 3600
    let builder = SignedFileBuilder()

    private func pair(
        license: SignedFileBuilder.License = .init(),
        machine: SignedFileBuilder.Machine = .init(),
        fingerprint: String = SignedFileBuilder.fingerprint,
        options: LicenseVerifyOptions = .init()
    ) throws -> VerifiedLicenseAndMachine {
        var options = options
        options.now = Self.now
        return try TamgaOffline.verifyLicenseAndMachine(
            licenseFile: builder.licenseFile(license), machineFile: builder.machineFile(machine),
            credentials: OfflineCredentials(
                licenseKey: SignedFileBuilder.licenseKey, fingerprint: fingerprint),
            signingKeys: [builder.signingKey], options: options)
    }

    @Test("a verified machine file exposes the signed ids and the raw payload")
    func exposesIdsAndRawPayload() throws {
        let spec = SignedFileBuilder.Machine()
        let verified = try MachineFile.parse(builder.machineFile(spec)).verifyWithClaims(
            signingKeys: [builder.signingKey], scheme: .ed25519Sign,
            licenseKey: SignedFileBuilder.licenseKey, fingerprint: SignedFileBuilder.fingerprint,
            options: MachineVerifyOptions(now: Self.now))
        #expect(verified.machine.licenseId == CheckoutFixture.licenseId)
        #expect(verified.machine.policyId == CheckoutFixture.policyId)
        #expect(verified.rawPayload == builder.machineJSON(spec))
    }

    @Test("a plain machine file copied to another machine throws fingerprintMismatch")
    func plainFingerprintBinding() {
        let error = checkoutError {
            _ = try MachineFile.parse(builder.machineFile()).verifyWithClaims(
                signingKeys: [builder.signingKey], scheme: .ed25519Sign,
                licenseKey: SignedFileBuilder.licenseKey, fingerprint: "another-machine",
                options: MachineVerifyOptions(now: Self.now))
        }
        #expect(error == .fingerprintMismatch)
    }

    @Test("machine options: encryption, expiry, licence and policy pins")
    func machineOptions() throws {
        func verify(_ machine: SignedFileBuilder.Machine, _ options: MachineVerifyOptions) throws {
            var options = options
            options.now = Self.now
            _ = try MachineFile.parse(builder.machineFile(machine)).verifyWithClaims(
                signingKeys: [builder.signingKey], scheme: .ed25519Sign,
                licenseKey: SignedFileBuilder.licenseKey,
                fingerprint: SignedFileBuilder.fingerprint, options: options)
        }
        func run(_ machine: SignedFileBuilder.Machine, _ options: MachineVerifyOptions) -> TamgaCheckoutError? {
            checkoutError { try verify(machine, options) }
        }
        #expect(run(.init(), .init(requireEncrypted: true)) == .encryptionRequired)
        #expect(run(.init(), .init(requireExpiry: true)) == .expiryRequired)
        #expect(run(.init(), .init(expectedLicenseId: "other"))
            == .licenseMismatch(expected: "other", actual: CheckoutFixture.licenseId))
        #expect(run(.init(), .init(expectedPolicyIds: ["x"]))
            == .policyMismatch(expected: ["x"], actual: CheckoutFixture.policyId))
        var encrypted = SignedFileBuilder.Machine()
        encrypted.encrypted = true
        try verify(encrypted, .init(requireEncrypted: true))
    }

    @Test("an issued-at in the future is refused for a machine file too")
    func machineFutureIat() {
        var machine = SignedFileBuilder.Machine()
        machine.iat = Self.now + 600
        let error = checkoutError {
            _ = try MachineFile.parse(builder.machineFile(machine)).verifyWithClaims(
                signingKeys: [builder.signingKey], scheme: .ed25519Sign,
                licenseKey: SignedFileBuilder.licenseKey,
                fingerprint: SignedFileBuilder.fingerprint,
                options: MachineVerifyOptions(now: Self.now))
        }
        #expect(error == .fileNotYetValid(iat: Self.now + 600))
    }

    @Test("the pair helper accepts a matching licence and machine file")
    func pairHappyPath() throws {
        var license = SignedFileBuilder.License()
        license.encrypted = true
        var machine = SignedFileBuilder.Machine()
        machine.encrypted = true
        let verified = try pair(
            license: license, machine: machine,
            options: LicenseVerifyOptions(
                expectedProductId: CheckoutFixture.productId, requireEncrypted: true))
        #expect(verified.license.license.id == verified.machine.machine.licenseId)
    }

    @Test("the pair helper rejects a machine file of another licence")
    func pairWrongLicense() {
        var machine = SignedFileBuilder.Machine()
        machine.licenseId = "lic_other"
        let error = checkoutError { _ = try pair(machine: machine) }
        #expect(error == .licenseMismatch(expected: CheckoutFixture.licenseId, actual: "lic_other"))
    }

    @Test("the pair helper rejects a machine file of another policy")
    func pairWrongPolicy() {
        var machine = SignedFileBuilder.Machine()
        machine.policyId = "pol-other"
        let error = checkoutError { _ = try pair(machine: machine) }
        #expect(error == .policyMismatch(
            expected: [CheckoutFixture.policyId], actual: "pol-other"))
    }

    @Test("the pair helper treats an absent licence or policy id as a payload error, never a pass")
    func pairMissingMachineIds() {
        var noLicense = SignedFileBuilder.Machine()
        noLicense.licenseId = nil
        var noPolicy = SignedFileBuilder.Machine()
        noPolicy.policyId = nil
        for machine in [noLicense, noPolicy] {
            let error = checkoutError { _ = try pair(machine: machine) }
            guard case .offlineFileFormat(let message)? = error else {
                Issue.record("expected offlineFileFormat, got \(String(describing: error))")
                continue
            }
            #expect(message.contains("missing the signed"))
        }
    }

    @Test("a stand-alone machine verify tolerates absent ids until an expectation names them")
    func standAloneMachineIds() throws {
        var machine = SignedFileBuilder.Machine()
        machine.licenseId = nil
        machine.policyId = nil
        func verify(_ options: MachineVerifyOptions) throws {
            var options = options
            options.now = Self.now
            _ = try MachineFile.parse(builder.machineFile(machine)).verifyWithClaims(
                signingKeys: [builder.signingKey], scheme: .ed25519Sign,
                licenseKey: SignedFileBuilder.licenseKey,
                fingerprint: SignedFileBuilder.fingerprint, options: options)
        }
        try verify(MachineVerifyOptions())   // TODO-MACH-IDS: deferred, see MachineFile+Binding
        for options in [MachineVerifyOptions(expectedLicenseId: CheckoutFixture.licenseId),
                        MachineVerifyOptions(expectedPolicyIds: [CheckoutFixture.policyId])] {
            let error = checkoutError { try verify(options) }
            guard case .offlineFileFormat? = error else {
                Issue.record("expected offlineFileFormat, got \(String(describing: error))")
                continue
            }
        }
    }

    @Test("the pair helper rejects another machine's fingerprint and an empty one")
    func pairFingerprint() {
        #expect(checkoutError { _ = try pair(fingerprint: "elsewhere") } == .fingerprintMismatch)
        #expect(checkoutError { _ = try pair(fingerprint: "") } == .fingerprintMismatch)
    }

    @Test("requireEncrypted on the pair applies to the machine file as well")
    func pairRequireEncryptedAppliesToBoth() {
        var license = SignedFileBuilder.License()
        license.encrypted = true
        let error = checkoutError {
            _ = try pair(license: license, options: LicenseVerifyOptions(requireEncrypted: true))
        }
        #expect(error == .encryptionRequired)
    }

    @Test("the pair helper applies the product pin to the licence")
    func pairProductPin() {
        let error = checkoutError {
            _ = try pair(options: LicenseVerifyOptions(expectedProductId: "prod-other"))
        }
        #expect(error == .productMismatch(
            expected: "prod-other", actual: CheckoutFixture.productId))
    }
}
