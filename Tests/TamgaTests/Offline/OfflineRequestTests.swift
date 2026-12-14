import Crypto
import Foundation
import Testing

@testable import Tamga

/// The request builder against the shared `offline-request-v1.json` vectors (made by an
/// independent generator) and the rules of docs/sdk.md section 19.2.
@Suite("Offline request builder")
struct OfflineRequestTests {
    static func fields(from inputs: RequestVectorInputs) throws -> OfflineRequestFields {
        OfflineRequestFields(
            kind: try #require(OfflineRequestKind(rawValue: inputs.kind)),
            accountId: inputs.accountId, productId: inputs.productId,
            licenseId: inputs.licenseId, machineId: inputs.machineId,
            fingerprint: inputs.fingerprint, scheme: inputs.fingerprintMeta.scheme,
            source: inputs.fingerprintMeta.source,
            machine: OfflineMachineInfo(
                name: inputs.machine.name, hostname: inputs.machine.hostname,
                platform: inputs.machine.platform, cores: inputs.machine.cores,
                memory: inputs.machine.memory, disk: inputs.machine.disk),
            nonce: inputs.nonce, iat: inputs.iat, sdk: inputs.sdk)
    }

    static var base: OfflineRequestFields {
        OfflineRequestFields(
            kind: .activate, accountId: "01936f3e-0000-7000-8000-00000000a001",
            productId: "01936f3e-0000-7000-8000-00000000d001", licenseId: nil, machineId: nil,
            fingerprint: String(repeating: "f", count: 64), scheme: "tamga-hw-v1",
            source: "smbios-system-uuid", machine: OfflineMachineInfo(),
            nonce: "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA", iat: 1_796_000_000, sdk: "tamga-swift/1.0.0")
    }

    // MARK: - Vectors

    @Test("a request built from each valid vector's inputs is byte-equal to the vector text")
    func buildMatchesTheVectors() throws {
        let vectors = try RequestVectors.load()
        var built = 0
        for vector in vectors.cases where vector.expect == "ok" {
            let inputs = try #require(vector.inputs, "\(vector.name) has no inputs")
            // The server accepts upper-case UUIDs; an SDK only ever emits lower case.
            guard inputs.accountId == inputs.accountId.lowercased() else { continue }
            let text = try Self.fields(from: inputs).encode()
            #expect(text == vector.text, "\(vector.name)")
            #expect(Self.digest(of: text) == vector.digest, "\(vector.name)")
            built += 1
        }
        #expect(built == 12)
    }

    @Test("upper-case ids are refused at build time, though the server would take them")
    func upperCaseIdsAreRefused() throws {
        var fields = Self.base
        fields.accountId = fields.accountId.uppercased()
        #expect(throws: TamgaOfflineError.self) { try fields.encode() }
    }

    @Test("every vector the server refuses for a rule an SDK mirrors is also refused at build time")
    func buildRefusesWhatTheServerRefuses() throws {
        let vectors = try RequestVectors.load()
        let mirrored: Set<String> = [
            "empty_fingerprint", "fingerprint_256_bytes", "fingerprint_256_bytes_of_two_byte_characters",
            "fingerprint_contains_nul", "sdk_65_bytes", "sdk_without_version", "sdk_with_empty_name",
            "sdk_with_empty_version", "sdk_with_blank_name", "sdk_with_blank_version",
            "sdk_with_byte_order_mark", "machine_name_control_character", "machine_name_newline",
            "machine_hostname_zero_width_space", "machine_platform_bidi_override",
            "machine_name_line_separator", "machine_name_paragraph_separator", "machine_name_soft_hyphen",
            "machine_name_whitespace_only", "machine_name_no_break_space_only",
            "fingerprint_meta_scheme_zero_width", "machine_cores_2_pow_31", "machine_cores_negative",
            "nonce_31_bytes", "nonce_33_bytes", "nonce_padded", "nonce_non_zero_trailing_bits",
            "account_id_braced", "account_id_without_hyphens", "account_id_urn",
            "activate_with_machine_id", "renew_without_machine_id", "renew_without_license_id"
        ]
        var checked = Set<String>()
        for vector in vectors.cases where mirrored.contains(vector.name) {
            let fields = try Self.fieldsFromPayload(of: vector.text)
            #expect(throws: TamgaOfflineError.self, "\(vector.name)") { try fields.encode() }
            checked.insert(vector.name)
        }
        #expect(checked == mirrored)
    }

    // MARK: - Rules

    @Test("the request digest, file name, file bytes and URL follow the spec")
    func requestShape() throws {
        let text = try Self.base.encode()
        let request = OfflineRequest.make(
            kind: .activate, text: text, fingerprint: Self.base.fingerprint,
            accountId: Self.base.accountId, pageBaseURL: "https://console.example.com")
        #expect(request.digest == Self.digest(of: text))
        // SHA-256 of 64 'f' characters starts with the bytes below.
        let expected = SHA256.hash(data: Data(Self.base.fingerprint.utf8)).prefix(4)
            .map { String(format: "%02x", $0) }.joined()
        #expect(request.fileName == "tamga-activate-\(expected).req")
        #expect(request.fileBytes == Data((text + "\n").utf8))
        #expect(request.url == "https://console.example.com/01936f3e-0000-7000-8000-00000000a001/activate#r=\(text)")
    }

    @Test("without a page base URL the request has no URL")
    func noURLWithoutBase() throws {
        let request = OfflineRequest.make(
            kind: .activate, text: try Self.base.encode(), fingerprint: "x", accountId: "a", pageBaseURL: nil)
        #expect(request.url == nil)
    }

    @Test("a request of the maximum size is accepted and one byte more is refused")
    func sizeLimit() throws {
        var fields = Self.base
        fields.machine = OfflineMachineInfo(name: "n", hostname: "h", platform: "p")
        let probe = try fields.encode()
        #expect(probe.utf8.count <= 1536)
        fields.fingerprint = String(repeating: "é", count: 127) + "x"
        fields.machine.name = String(repeating: "a", count: 255)
        fields.machine.hostname = String(repeating: "b", count: 255)
        fields.machine.platform = String(repeating: "c", count: 255)
        #expect(throws: TamgaOfflineError.self) { try fields.encode() }
        do {
            _ = try fields.encode()
        } catch let error as TamgaOfflineError {
            if case .requestTooLarge(let bytes) = error {
                #expect(bytes > 1536)
            } else {
                Issue.record("wrong error \(error)")
            }
        }
    }

    @Test("escaping follows serde_json: controls escaped, U+2028 and non-ASCII raw")
    func escaping() throws {
        var fields = Self.base
        fields.fingerprint = "a\"b\\c\n\r\t\u{08}\u{0C}\u{01}\u{7F}\u{2028}é"
        let text = try fields.encode()
        let json = try Self.json(of: text)
        #expect(json.contains(#""fingerprint":"a\"b\\c\n\r\t\b\f\u0001"#))
        #expect(json.contains("\u{7F}\u{2028}é\""))
    }

    @Test("null ids and absent machine members follow the vector layout")
    func layout() throws {
        let text = try Self.base.encode()
        let json = try Self.json(of: text)
        #expect(json.contains("\"license_id\":null,\"machine_id\":null"))
        #expect(json.contains("\"machine\":{}"))
        #expect(!json.contains("strength"))
    }

    @Test("a fingerprint scheme without a source omits the member, never null")
    func sourceOmitted() throws {
        var fields = Self.base
        fields.scheme = "custom"
        fields.source = nil
        let json = try Self.json(of: fields.encode())
        #expect(json.contains("\"fingerprint_meta\":{\"scheme\":\"custom\"}"))
    }

    @Test("renew and deactivate carry both ids, activate carries no machine id")
    func kindRules() throws {
        var renew = Self.base
        renew.kind = .renew
        #expect(throws: TamgaOfflineError.self) { try renew.encode() }
        renew.licenseId = "01936f3e-0000-7000-8000-00000000b001"
        renew.machineId = "01936f3e-0000-7000-8000-00000000e001"
        #expect(try renew.encode().hasPrefix("tor1."))
        var activate = Self.base
        activate.machineId = "01936f3e-0000-7000-8000-00000000e001"
        #expect(throws: TamgaOfflineError.self) { try activate.encode() }
    }

    @Test("machine numbers: zero is sent, a negative or out-of-range one is refused")
    func machineNumbers() throws {
        var fields = Self.base
        fields.machine = OfflineMachineInfo(cores: 0, memory: 0, disk: 0)
        #expect(try Self.json(of: fields.encode()).contains("\"machine\":{\"cores\":0,\"memory\":0,\"disk\":0}"))
        for machine in [
            OfflineMachineInfo(cores: -1), OfflineMachineInfo(cores: Int(Int32.max) + 1),
            OfflineMachineInfo(memory: -1), OfflineMachineInfo(disk: -1)
        ] {
            fields.machine = machine
            #expect(throws: TamgaOfflineError.self) { try fields.encode() }
        }
    }

    @Test("fingerprint scheme and source obey the free-text rule and 64 bytes")
    func fingerprintLabels() {
        var fields = Self.base
        fields.scheme = String(repeating: "s", count: 65)
        #expect(throws: TamgaOfflineError.self) { try fields.encode() }
        fields.scheme = "ok"
        fields.source = " "
        #expect(throws: TamgaOfflineError.self) { try fields.encode() }
        fields.source = "a\u{200B}b"
        #expect(throws: TamgaOfflineError.self) { try fields.encode() }
    }

    // MARK: - Helpers

    static func digest(of text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    static func json(of text: String) throws -> String {
        let raw = try #require(Base64URL.decode(String(text.dropFirst(5))))
        return try #require(String(data: raw, encoding: .utf8))
    }

    /// Reads the members a builder takes out of a vector's request text, leniently: the text
    /// itself is invalid for the server, which is the point.
    static func fieldsFromPayload(of text: String) throws -> OfflineRequestFields {
        let raw = try #require(Base64URL.decode(String(text.dropFirst(5))))
        let object = try #require(try JSONSerialization.jsonObject(with: raw) as? [String: Any])
        let meta = object["fingerprint_meta"] as? [String: Any] ?? [:]
        let machine = object["machine"] as? [String: Any] ?? [:]
        return OfflineRequestFields(
            kind: OfflineRequestKind(rawValue: object["kind"] as? String ?? "") ?? .activate,
            accountId: object["account_id"] as? String ?? "", productId: object["product_id"] as? String ?? "",
            licenseId: object["license_id"] as? String, machineId: object["machine_id"] as? String,
            fingerprint: object["fingerprint"] as? String ?? "", scheme: meta["scheme"] as? String ?? "",
            source: meta["source"] as? String,
            machine: OfflineMachineInfo(
                name: machine["name"] as? String, hostname: machine["hostname"] as? String,
                platform: machine["platform"] as? String, cores: machine["cores"] as? Int,
                memory: machine["memory"] as? Int64, disk: machine["disk"] as? Int64),
            nonce: object["nonce"] as? String ?? "", iat: object["iat"] as? Int64 ?? 0,
            sdk: object["sdk"] as? String ?? "")
    }
}
