import Crypto
import Foundation

@testable import Tamga

/// Builds Ed25519-signed `.lic` / `.machine` files with every signed field a
/// test might need to vary. For structural and negative cases only: the
/// server-issued fixtures remain the authority on the wire format.
struct SignedFileBuilder {
    static let issuedAt: Int64 = 1_767_225_600
    static let licenseKey = "LIC-KEY-1"
    static let fingerprint = "fp-abc123"

    let privateKey = Curve25519.Signing.PrivateKey()

    var signingKey: TamgaSigningKey {
        .ed25519(publicKey: privateKey.publicKey.rawRepresentation.base64EncodedString())
    }

    struct License {
        var id = CheckoutFixture.licenseId
        var key: String? = SignedFileBuilder.licenseKey
        var productId: String? = CheckoutFixture.productId
        var policyId: String? = CheckoutFixture.policyId
        var suspended = false
        var expiry: String?
        var entitlements: [String]?
        var scheme = "ED25519_SIGN"
        var iat = SignedFileBuilder.issuedAt
        var exp: Int64?
        var encrypted = false
    }

    struct Machine {
        var licenseId: String? = CheckoutFixture.licenseId
        var policyId: String? = CheckoutFixture.policyId
        var fingerprint = SignedFileBuilder.fingerprint
        var iat = SignedFileBuilder.issuedAt
        var exp: Int64?
        var encrypted = false
        /// Raw JSON members appended inside `attributes`, each with a leading
        /// comma, for attributes a test needs the payload to carry.
        var extraAttributes = ""
    }

    private static func field(_ name: String, _ value: String?) -> String {
        value.map { "\"\(name)\":\"\($0)\"," } ?? ""
    }

    func licenseJSON(_ spec: License) -> Data {
        let entitlements = spec.entitlements.map {
            "\"entitlements\":[" + $0.map { "\"\($0)\"" }.joined(separator: ",") + "],"
        } ?? ""
        let exp = spec.exp.map { ",\"exp\":\($0)" } ?? ""
        let json = """
        {"data":{"id":"\(spec.id)","type":"licenses","attributes":{\
        \(Self.field("key", spec.key))\(Self.field("product_id", spec.productId))\
        \(Self.field("policy_id", spec.policyId))\(Self.field("expiry", spec.expiry))\
        \(entitlements)"scheme":"\(spec.scheme)","suspended":\(spec.suspended)}},\
        "meta":{"iat":\(spec.iat),"jti":"jti-1","kid":"\(signingKey.kid)"\(exp)}}
        """
        return Data(json.utf8)
    }

    func licenseFile(_ spec: License = License()) -> String {
        let json = licenseJSON(spec)
        let enc = spec.encrypted
            ? CheckoutFixture.encryptedEnc(
                json: json, key: Hkdf.deriveLicenseFileKey(licenseKey: Self.licenseKey))
            : CheckoutFixture.plainEnc(json: json)
        let alg = spec.encrypted ? "aes-256-gcm+ed25519+v2" : "base64+ed25519+v2"
        return CheckoutFixture.wrapLicensePEM(
            enc: enc, sig: CheckoutFixture.ed25519Sign(enc: enc, privateKey: privateKey), alg: alg)
    }

    func machineJSON(_ spec: Machine) -> Data {
        let exp = spec.exp.map { ",\"exp\":\($0)" } ?? ""
        let json = """
        {"data":{"id":"mach_123","type":"machines","attributes":{\
        \(Self.field("license_id", spec.licenseId))\(Self.field("policy_id", spec.policyId))\
        "fingerprint":"\(spec.fingerprint)","heartbeat_status":"NOT_STARTED"\(spec.extraAttributes)}},\
        "meta":{"iat":\(spec.iat),"jti":"jti-2","kid":"\(signingKey.kid)"\(exp)}}
        """
        return Data(json.utf8)
    }

    func machineFile(_ spec: Machine = Machine()) -> String {
        let json = machineJSON(spec)
        let enc = spec.encrypted
            ? CheckoutFixture.machineEncryptedEnc(
                json: json,
                key: Hkdf.deriveMachineFileKey(
                    licenseKey: Self.licenseKey, fingerprint: spec.fingerprint))
            : CheckoutFixture.plainEnc(json: json)
        let alg = spec.encrypted ? "aes-256-gcm+ed25519+v2" : "base64+ed25519+v2"
        return CheckoutFixture.wrapMachinePEM(
            enc: enc, sig: CheckoutFixture.ed25519Sign(enc: enc, privateKey: privateKey), alg: alg)
    }
}
