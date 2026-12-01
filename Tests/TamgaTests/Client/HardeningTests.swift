import Foundation
import Testing

@testable import Tamga

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Online behaviour added by the 2026-11 hardening: validate-key scope, the
/// client-side scope assertion, fail-closed activation, and checkout defaults.
@Suite("Online hardening")
struct HardeningTests {
    static let product = "01936f3e-0000-7000-8000-00000000d001"
    static let otherProduct = "01936f3e-0000-7000-8000-00000000d999"

    static func validation(
        product: String? = HardeningTests.product, code: String = "VALID", valid: Bool = true
    ) -> String {
        let productField = product.map { ",\"product_id\":\"\($0)\"" } ?? ""
        return """
        {"data":{"id":"lic-1","type":"licenses","attributes":{"key":"K","policy_id":"pol-1"\(productField)}},\
        "meta":{"ts":"2026-08-20T10:00:00Z","valid":\(valid),"detail":"d","code":"\(code)"}}
        """
    }

    static func jsonBody(_ performer: MockPerformer, at index: Int) async throws -> [String: Any] {
        let data = try #require(await performer.request(at: index)?.httpBody)
        return try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    // MARK: validate-key scope

    @Test("validateByKey sends the scope as a top-level member beside the key")
    func validateKeySendsScope() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Self.validation())

        _ = try await TamgaClient.mocked(performer).validateByKey(
            "K", scope: Scope(product: Self.product, version: "1.0.0", checksum: "abc"))

        let body = try await Self.jsonBody(performer, at: 0)
        #expect(body["key"] as? String == "K")
        let scope = try #require(body["scope"] as? [String: Any])
        #expect(scope["product"] as? String == Self.product)
        #expect(scope["version"] == nil && scope["checksum"] == nil)
        #expect(body.count == 2)
    }

    @Test("validateByKey without a scope still sends a flat key-only body")
    func validateKeyWithoutScopeIsFlat() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Self.validation())
        _ = try await TamgaClient.mocked(performer).validateByKey("K")
        let body = try await Self.jsonBody(performer, at: 0)
        #expect(body.keys.sorted() == ["key"])
    }

    // MARK: product pin and assertion

    @Test("a product-pinned client merges scope.product into every validation")
    func productPinMerges() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Self.validation())
        let client = TamgaClient.mocked(performer, productId: Self.product)

        _ = try await client.validateByKey("K")
        _ = try await client.validateById("lic-1")

        for index in 0..<2 {
            let text = await performer.requestBody(at: index)
            #expect(text.contains(Self.product), "request \(index) carries the pinned product")
        }
    }

    @Test("an explicit scope.product wins over the client's pin")
    func explicitScopeWinsOverPin() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Self.validation(product: Self.otherProduct))
        let client = TamgaClient.mocked(performer, productId: Self.product)

        let result = try await client.validateByKey("K", scope: Scope(product: Self.otherProduct))

        #expect(await performer.requestBody(at: 0).contains(Self.otherProduct))
        #expect(result.meta.valid)
    }

    @Test("a VALID reply for another product is flipped to PRODUCT_SCOPE_MISMATCH")
    func assertionFlipsAValidReply() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Self.validation(product: Self.otherProduct))

        let result = try await TamgaClient.mocked(performer, productId: Self.product).validateByKey("K")

        #expect(!result.isValid)
        #expect(result.meta.code == .productScopeMismatch)
    }

    @Test("the assertion also covers validateById and a policy scope")
    func assertionCoversByIdAndPolicy() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Self.validation())
        let client = TamgaClient.mocked(performer)

        let byId = try await client.validateById(
            "lic-1", options: ValidateOptions(scope: Scope(product: Self.otherProduct)))
        let byPolicy = try await client.validateById(
            "lic-1", options: ValidateOptions(scope: Scope(policy: "pol-other")))

        #expect(byId.meta.code == .productScopeMismatch)
        #expect(byPolicy.meta.code == .policyScopeMismatch)
    }

    @Test("the assertion is fail-closed: a reply with no product_id under a product scope is a mismatch")
    func assertionFailsClosedWithoutIds() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Self.validation(product: nil))
        let client = TamgaClient.mocked(performer, productId: Self.product)
        let byKey = try await client.validateByKey("K")
        let byId = try await client.validateById("lic-1")
        #expect(!byKey.isValid && byKey.meta.code == .productScopeMismatch)
        #expect(!byId.isValid && byId.meta.code == .productScopeMismatch)

        // No policy_id under a policy scope, with the product fine.
        let noPolicy = MockPerformer()
        await noPolicy.enqueue(body: """
        {"data":{"id":"lic-1","type":"licenses","attributes":{"product_id":"\(Self.product)"}},\
        "meta":{"ts":"2026-08-20T10:00:00Z","valid":true,"detail":"d","code":"VALID"}}
        """)
        let policy = try await TamgaClient.mocked(noPolicy).validateById(
            "lic-1", options: ValidateOptions(scope: Scope(policy: "pol-1")))
        #expect(policy.meta.code == .policyScopeMismatch)
    }

    @Test("no scope means nothing to assert, and a case-different id of the right product passes")
    func assertionIsSilentWithoutScope() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Self.validation(product: nil))
        #expect(try await TamgaClient.mocked(performer).validateByKey("K").isValid)

        let upper = MockPerformer()
        await upper.enqueue(body: Self.validation(product: Self.product.uppercased()))
        let client = TamgaClient.mocked(upper, productId: Self.product)
        #expect(try await client.validateByKey("K").isValid)
    }

    @Test("a non-2xx reply is the usual typed error, not relabelled by the assertion")
    func nonSuccessIsNotRelabelled() async throws {
        let performer = MockPerformer()
        await performer.enqueue(status: 403, body: "{\"errors\":[{\"code\":\"FORBIDDEN\"}]}")
        do {
            _ = try await TamgaClient.mocked(performer, productId: Self.product).validateByKey("K")
            Issue.record("must throw")
        } catch let error as TamgaError {
            #expect(error.apiCode == "FORBIDDEN")
        }
    }

    @Test("quickValidate stays flat and is documented, not refused, for a pinned client")
    func quickValidateIsNotRefusedForAPinnedClient() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: """
        {"ts":"2026-08-20T10:00:00Z","valid":true,"detail":"d","code":"VALID"}
        """)
        let meta = try await TamgaClient.mocked(performer, productId: Self.product).quickValidate("lic-1")
        #expect(meta.valid)
        #expect(await performer.request(at: 0)?.httpMethod == "GET")
        #expect(await performer.request(at: 0)?.httpBody == nil)
    }

    // MARK: checkout

    @Test("checkout defaults to encrypted under licence-key auth, plain under a bearer token")
    func checkoutEncryptionDefault() async throws {
        for (auth, expected) in [(AuthTransport.licenseKey("k"), "true"),
                                 (.basicLicenseKey("k"), "true"), (.bearer("t"), "false")] {
            let performer = MockPerformer()
            await performer.enqueue(body: "-----BEGIN LICENSE FILE-----\nx\n-----END LICENSE FILE-----")
            _ = try await TamgaClient.mocked(performer, auth: auth).checkOutLicense("lic-1")
            #expect(await performer.request(at: 0)?.url?.query?.contains("encrypt=\(expected)") == true)
        }
    }

    @Test("an explicit encrypt flag wins in both directions, over GET and POST")
    func explicitEncryptWins() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: "-----BEGIN LICENSE FILE-----\nx\n-----END LICENSE FILE-----")
        _ = try await TamgaClient.mocked(performer).checkOutLicense(
            "lic-1", options: CheckOutOptions(encrypt: false))
        #expect(await performer.request(at: 0)?.url?.query?.contains("encrypt=false") == true)

        let post = MockPerformer()
        await post.enqueue(body: "{\"data\":{\"id\":\"x\",\"attributes\":{\"certificate\":\"c\"}}}")
        _ = try await TamgaClient.mocked(post).checkOutLicense(
            "lic-1", options: CheckOutOptions(usePost: true))
        #expect(await post.requestBody(at: 0).contains("\"encrypt\":true"))
        #expect(CheckOutOptions(encrypt: true).encrypt)
        #expect(!CheckOutOptions().encrypt)
    }

    @Test("the ttl is passed through unchanged")
    func ttlPassesThrough() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: "-----BEGIN LICENSE FILE-----\nx\n-----END LICENSE FILE-----")
        _ = try await TamgaClient.mocked(performer).checkOutLicense(
            "lic-1", options: CheckOutOptions(ttl: 86_400))
        #expect(await performer.request(at: 0)?.url?.query?.contains("ttl=86400") == true)
    }

    // MARK: server codes

    @Test("ENCRYPTION_REQUIRED, LICENSE_SUSPENDED and LICENSE_EXPIRED 422s parse into typed accessors")
    func newServerCodes() async throws {
        for (code, check) in [
            (TamgaAPIErrorCode.encryptionRequired, { (error: TamgaError) in error.isEncryptionRequired }),
            (TamgaAPIErrorCode.licenseSuspended, { $0.isLicenseSuspended }),
            (TamgaAPIErrorCode.licenseExpired, { $0.isLicenseExpired })
        ] {
            let performer = MockPerformer()
            await performer.enqueue(status: 422, body: "{\"errors\":[{\"code\":\"\(code)\",\"detail\":\"d\"}]}")
            do {
                _ = try await TamgaClient.mocked(performer).checkOutLicense("lic-1")
                Issue.record("must throw")
            } catch let error as TamgaError {
                #expect(error.apiCode == code)
                #expect(error.httpStatus == 422)
                #expect(check(error), "\(code)")
            }
        }
    }

    // MARK: offline proof v2

    @Test("generateOfflineProof returns proof_v2 beside proof, and nil on an older server")
    func proofV2Result() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: """
        {"data":{"id":"mach-1","type":"machines","attributes":{"fingerprint":"fp-1"}},\
        "meta":{"proof":"v1x0.AAAA","proof_v2":"v2.aaa.bbb"}}
        """)
        await performer.enqueue(body: """
        {"data":{"id":"mach-1","type":"machines","attributes":{"fingerprint":"fp-1"}},\
        "meta":{"proof":"v1x0.AAAA"}}
        """)
        let client = TamgaClient.mocked(performer)

        let newer = try await client.generateOfflineProof(machineId: "mach-1")
        let older = try await client.generateOfflineProof(machineId: "mach-1")

        #expect(newer.proof == "v1x0.AAAA" && newer.proofV2 == "v2.aaa.bbb")
        #expect(older.proofV2 == nil)
    }
}

/// Server error mapping keys on the error `code`, never on the HTTP status.
@Suite("Server error mapping by code")
struct ErrorCodeMappingTests {
    private func apiError(
        status: Int, code: String, signing: ResponseSigning? = nil, call: (TamgaClient) async throws -> Void
    ) async -> TamgaError? {
        let performer = MockPerformer()
        await performer.enqueue(status: status, body: "{\"errors\":[{\"code\":\"\(code)\",\"detail\":\"d\"}]}")
        do {
            try await call(TamgaClient.mocked(performer, responseSigning: signing))
            return nil
        } catch let error as TamgaError {
            return error
        } catch {
            return nil
        }
    }

    @Test("LICENSE_SUSPENDED and LICENSE_EXPIRED map to the same typed error at 401 and at 422")
    func licenseStateCodesIgnoreTheStatus() async {
        for status in [401, 422] {
            let suspended = await apiError(status: status, code: "LICENSE_SUSPENDED") {
                _ = try await $0.validateById("lic-1")
            }
            let expired = await apiError(status: status, code: "LICENSE_EXPIRED") {
                _ = try await $0.validateByKey("K")
            }
            #expect(suspended?.isLicenseSuspended == true && suspended?.httpStatus == status, "\(status)")
            #expect(expired?.isLicenseExpired == true && expired?.httpStatus == status, "\(status)")
            #expect(suspended?.isLicenseAuthenticationRejected == true)
        }
    }

    @Test("BODY_INVALID is a 422 for a rejected validate-key body, and maps by its code")
    func bodyInvalid() async {
        for status in [422, 400] {
            let error = await apiError(status: status, code: "BODY_INVALID") {
                _ = try await $0.validateByKey("K", scope: Scope(product: "p"))
            }
            #expect(error?.apiCode == TamgaAPIErrorCode.bodyInvalid, "\(status)")
            #expect(error?.isBodyInvalid == true && error?.httpStatus == status, "\(status)")
        }
        #expect(TamgaAPIErrorCode.bodyInvalid == "BODY_INVALID")
    }

    @Test("SIGNING_KEY_MISSING on a signed validation is a typed error even when require is false")
    func signingKeyMissingOnValidation() async {
        for require in [false, true] {
            let error = await apiError(
                status: 422, code: "SIGNING_KEY_MISSING",
                signing: ResponseSigning(keySet: [], require: require)
            ) { _ = try await $0.validateByKey("K") }
            #expect(error?.isSigningKeyMissing == true, "require \(require)")
            #expect(error?.httpStatus == 422, "require \(require)")
        }
    }

    @Test("every documented code round-trips at every status that carries it")
    func codesRoundTripAtAnyStatus() async {
        let codes = ["LICENSE_SUSPENDED", "LICENSE_EXPIRED", "BODY_INVALID", "SIGNING_KEY_MISSING",
                     "ENCRYPTION_REQUIRED", "SCOPE_NOT_SUPPORTED"]
        for code in codes {
            for status in [400, 401, 403, 422] {
                let error = await apiError(status: status, code: code) { _ = try await $0.validateByKey("K") }
                #expect(error?.apiCode == code && error?.httpStatus == status, "\(code) at \(status)")
            }
        }
    }
}
