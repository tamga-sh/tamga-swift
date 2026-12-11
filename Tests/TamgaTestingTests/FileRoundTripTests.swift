import Foundation
import Tamga
import TamgaTesting
import Testing

@Suite("TamgaTesting: licence and machine files verify through the public verifiers")
struct FileRoundTripTests {
    let key: TestSigningKey

    init() throws {
        key = try TestSigningKey()
    }

    @Test("a plain licence file verifies and carries the payload's fields")
    func plainLicense() throws {
        let payload = TestLicensePayload(
            name: "Pro", entitlements: ["SYNC", "EXPORT"],
            claims: TestFileClaims(expiresAt: TestFileClaims().issuedAt + 3600))
        let pem = try key.licenseFile(payload)
        #expect(pem.hasPrefix("-----BEGIN LICENSE FILE-----\n"))
        #expect(pem.hasSuffix("\n-----END LICENSE FILE-----"))

        let verified = try LicenseFile.parse(pem).verifyWithClaims(
            signingKeys: [key.signingKey], licenseKey: Fixtures.licenseKey, now: Fixtures.now(payload.claims))
        #expect(verified.license.id == payload.id)
        #expect(verified.license.key == payload.key)
        #expect(verified.license.productId == payload.productId)
        #expect(verified.license.policyId == payload.policyId)
        #expect(verified.license.name == "Pro")
        #expect(verified.license.entitlements == ["SYNC", "EXPORT"])
        #expect(verified.license.suspended == false)
        #expect(verified.license.scheme == "ML_DSA_87_SIGN")
        #expect(verified.claims.kid == key.kid)
        #expect(verified.claims.exp == payload.claims.expiresAt)
        #expect(verified.key.kid == key.kid)
        #expect(!verified.key.isRetired)
    }

    @Test("an encrypted licence file verifies only with the licence key it was sealed for")
    func encryptedLicense() throws {
        let payload = TestLicensePayload(key: "ANOTHER-KEY")
        let pem = try key.licenseFile(payload, encrypted: true)
        let file = try LicenseFile.parse(pem)
        #expect(!pem.contains(payload.id))

        let verified = try file.verifyWithClaims(
            signingKeys: [key.signingKey], licenseKey: "ANOTHER-KEY", now: Fixtures.now(payload.claims))
        #expect(verified.license.key == "ANOTHER-KEY")

        #expect(throws: TamgaCheckoutError.self) {
            try file.verifyWithClaims(
                signingKeys: [key.signingKey], licenseKey: "WRONG-KEY", now: Fixtures.now(payload.claims))
        }
        let options = LicenseVerifyOptions(requireEncrypted: true, now: Fixtures.now(payload.claims))
        _ = try file.verifyWithClaims(signingKeys: [key.signingKey], licenseKey: "ANOTHER-KEY", options: options)
    }

    @Test("an encrypted licence file needs a licence key to seal with")
    func encryptedLicenseNeedsKey() {
        #expect(throws: TestSignerError.self) {
            try key.licenseFile(TestLicensePayload(key: nil), encrypted: true)
        }
    }

    @Test("licence fields are overridable: suspended, expiry, scheme and extra attributes")
    func licenseOverrides() throws {
        let issued = TestFileClaims().issuedAt
        let payload = TestLicensePayload(
            suspended: true, expiry: Date(timeIntervalSince1970: TimeInterval(issued + 7200)),
            extraAttributes: ["metadata": .object(["tier": .string("pro")]), "max_machines": .int(3)])
        let file = try LicenseFile.parse(key.licenseFile(payload))

        let lenient = LicenseVerifyOptions(enforceLicenseState: false, now: issued + 10)
        let verified = try file.verifyWithClaims(
            signingKeys: [key.signingKey], licenseKey: Fixtures.licenseKey, options: lenient)
        #expect(verified.license.suspended)
        #expect(verified.license.maxMachines == 3)
        #expect(verified.license.metadata?["tier"] == .string("pro"))
        #expect(verified.license.expiry?.timeIntervalSince1970 == TimeInterval(issued + 7200))

        let strict = LicenseVerifyOptions(now: issued + 10)
        #expect(throws: TamgaCheckoutError.self) {
            try file.verifyWithClaims(
                signingKeys: [key.signingKey], licenseKey: Fixtures.licenseKey, options: strict)
        }
    }

    @Test("a plain machine file verifies and carries the payload's fields")
    func plainMachine() throws {
        let payload = TestMachinePayload(name: "dev box", platform: "macos")
        let pem = try key.machineFile(payload)
        #expect(pem.hasPrefix("-----BEGIN MACHINE FILE-----\n"))

        let verified = try MachineFile.parse(pem).verifyWithClaims(
            signingKeys: [key.signingKey], scheme: .mlDsa87Sign, licenseKey: Fixtures.licenseKey,
            fingerprint: payload.fingerprint, now: Fixtures.now(payload.claims))
        #expect(verified.machine.id == payload.id)
        #expect(verified.machine.licenseId == payload.licenseId)
        #expect(verified.machine.policyId == payload.policyId)
        #expect(verified.machine.fingerprint == payload.fingerprint)
        #expect(verified.machine.name == "dev box")
        #expect(verified.claims.kid == key.kid)
    }

    @Test("an encrypted machine file verifies only with the licence key and fingerprint it was sealed for")
    func encryptedMachine() throws {
        let payload = TestMachinePayload(fingerprint: "fp-sealed")
        let pem = try key.machineFile(payload, encryptedWithLicenseKey: Fixtures.licenseKey)
        let file = try MachineFile.parse(pem)
        let now = Fixtures.now(payload.claims)

        let verified = try file.verifyWithClaims(
            signingKeys: [key.signingKey], scheme: .mlDsa87Sign, licenseKey: Fixtures.licenseKey,
            fingerprint: "fp-sealed", now: now)
        #expect(verified.machine.fingerprint == "fp-sealed")

        #expect(throws: TamgaCheckoutError.self) {
            try file.verifyWithClaims(
                signingKeys: [key.signingKey], scheme: .mlDsa87Sign, licenseKey: Fixtures.licenseKey,
                fingerprint: "fp-other", now: now)
        }
        #expect(throws: TamgaCheckoutError.self) {
            try file.verifyWithClaims(
                signingKeys: [key.signingKey], scheme: .mlDsa87Sign, licenseKey: "WRONG-KEY",
                fingerprint: "fp-sealed", now: now)
        }
    }

    @Test("a licence file and a machine file from defaults verify as a pair, plain and encrypted")
    func pair() throws {
        let claims = TestFileClaims()
        for encrypted in [false, true] {
            let license = try key.licenseFile(TestLicensePayload(claims: claims), encrypted: encrypted)
            let machine = try key.machineFile(
                TestMachinePayload(claims: claims), encryptedWithLicenseKey: encrypted ? Fixtures.licenseKey : nil)
            let pair = try TamgaOffline.verifyLicenseAndMachine(
                licenseFile: license, machineFile: machine,
                credentials: OfflineCredentials(licenseKey: Fixtures.licenseKey, fingerprint: Fixtures.fingerprint),
                signingKeys: [key.signingKey], options: LicenseVerifyOptions(now: Fixtures.now(claims)))
            #expect(pair.machine.machine.licenseId == pair.license.license.id)
            #expect(pair.machine.machine.policyId == pair.license.license.policyId)
        }
    }

    @Test("a machine file for another licence is refused as a pair")
    func pairMismatch() throws {
        let claims = TestFileClaims()
        let license = try key.licenseFile(TestLicensePayload(claims: claims))
        let machine = try key.machineFile(TestMachinePayload(licenseId: "someone-elses-licence", claims: claims))
        #expect(throws: TamgaCheckoutError.self) {
            try TamgaOffline.verifyLicenseAndMachine(
                licenseFile: license, machineFile: machine,
                credentials: OfflineCredentials(licenseKey: Fixtures.licenseKey, fingerprint: Fixtures.fingerprint),
                signingKeys: [key.signingKey], options: LicenseVerifyOptions(now: Fixtures.now(claims)))
        }
    }

    @Test("a raw JSON payload is signed byte for byte")
    func rawPayloads() throws {
        let claims = TestFileClaims()
        let licenseJSON = try TestLicensePayload(id: "raw-licence", claims: claims).json(signedBy: key)
        let license = try LicenseFile.parse(key.licenseFile(rawPayload: licenseJSON)).verifyWithClaims(
            signingKeys: [key.signingKey], licenseKey: Fixtures.licenseKey, now: Fixtures.now(claims))
        #expect(license.rawPayload == licenseJSON)
        #expect(license.license.id == "raw-licence")

        let machineJSON = try TestMachinePayload(id: "raw-machine", claims: claims).json(signedBy: key)
        let material = TestMachineKeyMaterial(licenseKey: Fixtures.licenseKey, fingerprint: Fixtures.fingerprint)
        for sealed in [nil, material] {
            let machine = try MachineFile.parse(key.machineFile(rawPayload: machineJSON, encryptedWith: sealed))
                .verifyWithClaims(
                    signingKeys: [key.signingKey], scheme: .mlDsa87Sign, licenseKey: Fixtures.licenseKey,
                    fingerprint: Fixtures.fingerprint, now: Fixtures.now(claims))
            #expect(machine.rawPayload == machineJSON)
            #expect(machine.machine.id == "raw-machine")
        }

        let sealedLicense = try LicenseFile.parse(
            key.licenseFile(rawPayload: licenseJSON, encryptedWithLicenseKey: Fixtures.licenseKey))
            .verifyWithClaims(
                signingKeys: [key.signingKey], licenseKey: Fixtures.licenseKey, now: Fixtures.now(claims))
        #expect(sealedLicense.rawPayload == licenseJSON)
    }

    @Test("a payload the verifier requires fields of is refused when they are omitted")
    func omittedRequiredFields() throws {
        let claims = TestFileClaims()
        for payload in [TestLicensePayload(productId: nil, claims: claims),
                        TestLicensePayload(policyId: nil, claims: claims)] {
            #expect(throws: TamgaCheckoutError.self) {
                try LicenseFile.parse(key.licenseFile(payload)).verifyWithClaims(
                    signingKeys: [key.signingKey], licenseKey: Fixtures.licenseKey, now: Fixtures.now(claims))
            }
        }
    }

    @Test("claims are overridable: expiry, issue time and the named kid")
    func claimOverrides() throws {
        let issued: Int64 = 1_767_225_600
        let claims = TestFileClaims(issuedAt: issued, expiresAt: issued + 60, jti: "fixed-jti", kid: "0123456789abcdef")
        let file = try LicenseFile.parse(key.licenseFile(TestLicensePayload(claims: claims)))
        let verified = try file.verifyWithClaims(
            signingKeys: [key.signingKey], licenseKey: Fixtures.licenseKey, now: issued + 30)
        #expect(verified.claims.iat == issued)
        #expect(verified.claims.exp == issued + 60)
        #expect(verified.claims.jti == "fixed-jti")
        #expect(verified.claims.kid == "0123456789abcdef")
        #expect(throws: TamgaCheckoutError.expired(issued + 60)) {
            try file.verifyWithClaims(
                signingKeys: [key.signingKey], licenseKey: Fixtures.licenseKey, now: issued + 200)
        }
        #expect(throws: TamgaCheckoutError.fileNotYetValid(iat: issued)) {
            try file.verifyWithClaims(
                signingKeys: [key.signingKey], licenseKey: Fixtures.licenseKey, now: issued - 1000)
        }
    }
}
