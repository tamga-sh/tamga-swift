import Foundation
import Testing

@testable import Tamga

/// `license_id` and `policy_id` are required on every verified `.machine`, at
/// every verify entry point. The server has signed both since 2026-09-06
/// (`MachineResource`, tamga-api commit 748edba); a file without them is a payload
/// error, never a pass.
@Suite("Machine ids are required")
struct MachineIdsRequiredTests {
    static let now = SignedFileBuilder.issuedAt + 3600
    let builder = SignedFileBuilder()

    private func machine(licenseId: String? = CheckoutFixture.licenseId,
                         policyId: String? = CheckoutFixture.policyId) -> SignedFileBuilder.Machine {
        var spec = SignedFileBuilder.Machine()
        spec.licenseId = licenseId
        spec.policyId = policyId
        return spec
    }

    /// Every public stand-alone entry point, so none can be left behind.
    private func entryPoints(_ spec: SignedFileBuilder.Machine) throws -> [(String, () throws -> Void)] {
        let pem = builder.machineFile(spec)
        let publicKey = builder.privateKey.publicKey.rawRepresentation
        let key = SignedFileBuilder.licenseKey
        let print = SignedFileBuilder.fingerprint
        let keys = [builder.signingKey]
        let options = MachineVerifyOptions(now: Self.now)
        return [
            ("verifyWithClaims(publicKey, now:)", {
                _ = try MachineFile.parse(pem).verifyWithClaims(
                    scheme: .ed25519Sign, publicKey: publicKey, licenseKey: key,
                    fingerprint: print, now: Self.now)
            }),
            ("verifyWithClaims(publicKey, options:)", {
                _ = try MachineFile.parse(pem).verifyWithClaims(
                    scheme: .ed25519Sign, publicKey: publicKey, licenseKey: key,
                    fingerprint: print, options: options)
            }),
            ("verifyAndDecrypt(publicKey)", {
                _ = try MachineFile.parse(pem).verifyAndDecrypt(
                    scheme: .ed25519Sign, publicKey: publicKey, licenseKey: key,
                    fingerprint: print, options: options)
            }),
            ("verifyWithClaims(signingKeys, now:)", {
                _ = try MachineFile.parse(pem).verifyWithClaims(
                    signingKeys: keys, scheme: .ed25519Sign, licenseKey: key,
                    fingerprint: print, now: Self.now)
            }),
            ("verifyWithClaims(signingKeys, options:)", {
                _ = try MachineFile.parse(pem).verifyWithClaims(
                    signingKeys: keys, scheme: .ed25519Sign, licenseKey: key,
                    fingerprint: print, options: options)
            }),
            ("verifyAndDecrypt(signingKeys)", {
                _ = try MachineFile.parse(pem).verifyAndDecrypt(
                    signingKeys: keys, scheme: .ed25519Sign, licenseKey: key,
                    fingerprint: print, options: options)
            })
        ]
    }

    @Test("a file with both ids verifies at every stand-alone entry point")
    func bothIdsPass() throws {
        for (name, call) in try entryPoints(machine()) {
            do { try call() } catch { Issue.record("\(name): \(error)") }
        }
    }

    @Test("an absent license_id is a payload error at every stand-alone entry point")
    func absentLicenseId() throws {
        for (name, call) in try entryPoints(machine(licenseId: nil)) {
            let error = checkoutError { try call() }
            guard case .offlineFileFormat(let message)? = error else {
                Issue.record("\(name): expected offlineFileFormat, got \(String(describing: error))")
                continue
            }
            #expect(message.contains("license_id"), "\(name)")
        }
    }

    @Test("an absent policy_id is a payload error at every stand-alone entry point")
    func absentPolicyId() throws {
        for (name, call) in try entryPoints(machine(policyId: nil)) {
            let error = checkoutError { try call() }
            guard case .offlineFileFormat(let message)? = error else {
                Issue.record("\(name): expected offlineFileFormat, got \(String(describing: error))")
                continue
            }
            #expect(message.contains("policy_id"), "\(name)")
        }
    }

    @Test("the pair helper refuses an absent license_id or policy_id")
    func pairHelper() {
        for (spec, field) in [(machine(licenseId: nil), "license_id"), (machine(policyId: nil), "policy_id")] {
            let error = checkoutError {
                _ = try TamgaOffline.verifyLicenseAndMachine(
                    licenseFile: builder.licenseFile(), machineFile: builder.machineFile(spec),
                    credentials: OfflineCredentials(
                        licenseKey: SignedFileBuilder.licenseKey, fingerprint: SignedFileBuilder.fingerprint),
                    signingKeys: [builder.signingKey], options: LicenseVerifyOptions(now: Self.now))
            }
            guard case .offlineFileFormat(let message)? = error else {
                Issue.record("\(field): expected offlineFileFormat, got \(String(describing: error))")
                continue
            }
            #expect(message.contains(field))
        }
    }

    @Test("a machine file with the full real attribute set verifies and exposes every id")
    func fullyFormedMachineFile() throws {
        // TODO: swap in server-regenerated fixtures when the API team supplies them.
        // This one is minted by the test signer but mirrors the attribute set
        // `MachineResource` serialises.
        let json = Data("""
        {"data":{"id":"mach_123","type":"machines","attributes":{\
        "license_id":"\(CheckoutFixture.licenseId)","policy_id":"\(CheckoutFixture.policyId)",\
        "owner_id":"owner-1","group_id":null,"environment_id":"env-1",\
        "fingerprint":"\(SignedFileBuilder.fingerprint)","name":"box","hostname":"box.local",\
        "platform":"darwin","ip":"10.0.0.2","cores":8,"memory":16384,"disk":512000,\
        "heartbeat_status":"NOT_STARTED","last_heartbeat_at":null,"next_heartbeat_at":null,\
        "last_check_out_at":"2026-01-01T00:00:00Z","metadata":{"k":"v"},\
        "created":"2026-01-01T00:00:00Z","updated":"2026-01-01T00:00:00Z"}},\
        "meta":{"iat":\(SignedFileBuilder.issuedAt),"jti":"j","kid":"\(builder.signingKey.kid)"}}
        """.utf8)
        let enc = CheckoutFixture.plainEnc(json: json)
        let pem = CheckoutFixture.wrapMachinePEM(
            enc: enc, sig: CheckoutFixture.ed25519Sign(enc: enc, privateKey: builder.privateKey),
            alg: "base64+ed25519+v2")

        let verified = try MachineFile.parse(pem).verifyWithClaims(
            signingKeys: [builder.signingKey], scheme: .ed25519Sign,
            licenseKey: SignedFileBuilder.licenseKey, fingerprint: SignedFileBuilder.fingerprint,
            options: MachineVerifyOptions(now: Self.now))

        let machine = verified.machine
        #expect(machine.licenseId == CheckoutFixture.licenseId)
        #expect(machine.policyId == CheckoutFixture.policyId)
        #expect(machine.ownerId == "owner-1" && machine.groupId == nil && machine.environmentId == "env-1")
        #expect(machine.cores == 8 && machine.hostname == "box.local")
        #expect(verified.rawPayload == json)
    }
}
