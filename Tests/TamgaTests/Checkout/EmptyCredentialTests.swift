import Foundation
import Testing

@testable import Tamga

/// A plain file is bound only by comparison with what the caller holds, so an
/// empty licence key or fingerprint must be a mismatch on every entry point,
/// never a way to switch the comparison off.
@Suite("Empty credentials never disable the plain-file binding")
struct EmptyCredentialTests {
    static let builder = SignedFileBuilder()
    static let now = SignedFileBuilder.issuedAt

    @Test("a plain licence file with an empty licence key is licenseKeyMismatch on every entry point")
    func emptyLicenceKey() throws {
        let file = try LicenseFile.parse(Self.builder.licenseFile())
        let spki = Self.builder.privateKey.spki
        let keys = [Self.builder.signingKey]
        let calls: [(String, () throws -> Void)] = [
            ("verifyAndDecrypt(publicKey:)", {
                _ = try file.verifyAndDecrypt(publicKey: spki, licenseKey: "",
                                              options: LicenseVerifyOptions(now: Self.now))
            }),
            ("verifyWithClaims(publicKey:now:)", {
                _ = try file.verifyWithClaims(publicKey: spki, licenseKey: "", now: Self.now)
            }),
            ("verifyWithClaims(signingKeys:now:)", {
                _ = try file.verifyWithClaims(signingKeys: keys, licenseKey: "", now: Self.now)
            }),
            ("verifyAndDecrypt(signingKeys:)", {
                _ = try file.verifyAndDecrypt(signingKeys: keys, licenseKey: "",
                                              options: LicenseVerifyOptions(now: Self.now))
            })
        ]
        for (name, call) in calls {
            #expect(checkoutError(call) == .licenseKeyMismatch, "\(name)")
        }
    }

    @Test("a plain machine file with an empty fingerprint is fingerprintMismatch on every entry point")
    func emptyFingerprint() throws {
        let file = try MachineFile.parse(Self.builder.machineFile())
        let spki = Self.builder.privateKey.spki
        let keys = [Self.builder.signingKey]
        let licenseKey = SignedFileBuilder.licenseKey
        let options = MachineVerifyOptions(now: Self.now)
        let calls: [(String, () throws -> Void)] = [
            ("verifyAndDecrypt(publicKey:)", {
                _ = try file.verifyAndDecrypt(
                    scheme: .mlDsa87Sign, publicKey: spki, licenseKey: licenseKey, fingerprint: "",
                    options: options)
            }),
            ("verifyWithClaims(publicKey:now:)", {
                _ = try file.verifyWithClaims(
                    scheme: .mlDsa87Sign, publicKey: spki, licenseKey: licenseKey, fingerprint: "", now: Self.now)
            }),
            ("verifyWithClaims(signingKeys:now:)", {
                _ = try file.verifyWithClaims(
                    signingKeys: keys, scheme: .mlDsa87Sign, licenseKey: licenseKey, fingerprint: "", now: Self.now)
            })
        ]
        for (name, call) in calls {
            #expect(checkoutError(call) == .fingerprintMismatch, "\(name)")
        }
    }

    @Test("the same files verify with the real credentials, so the refusals are about the empty value")
    func realCredentialsVerify() throws {
        let licence = try LicenseFile.parse(Self.builder.licenseFile())
        _ = try licence.verifyWithClaims(
            publicKey: Self.builder.privateKey.spki, licenseKey: SignedFileBuilder.licenseKey, now: Self.now)
        let machine = try MachineFile.parse(Self.builder.machineFile())
        _ = try machine.verifyWithClaims(
            scheme: .mlDsa87Sign, publicKey: Self.builder.privateKey.spki,
            licenseKey: SignedFileBuilder.licenseKey, fingerprint: SignedFileBuilder.fingerprint, now: Self.now)
    }
}
