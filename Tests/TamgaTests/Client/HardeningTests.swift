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

    @Test("a reply that carries no product_id asserts nothing, and a match passes")
    func assertionIsSilentWithoutIds() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Self.validation(product: nil))
        let client = TamgaClient.mocked(performer, productId: Self.product)
        #expect(try await client.validateByKey("K").isValid)

        await performer.enqueue(body: Self.validation(product: Self.product.uppercased()))
        #expect(try await client.validateByKey("K").isValid)
    }

    // MARK: activateMachine

    private func activate(
        _ code: String, valid: Bool = false, deleteStatus: Int = 204, productId: String? = nil
    ) async throws -> (error: TamgaError?, deletes: Int) {
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.machine)
        await performer.enqueue(body: Self.validation(code: code, valid: valid))
        await performer.enqueue(status: deleteStatus, body: deleteStatus >= 400
            ? "{\"errors\":[{\"code\":\"INTERNAL_SERVER_ERROR\"}]}" : "")
        var thrown: TamgaError?
        do {
            _ = try await TamgaClient.mocked(performer, productId: productId).activateMachine(
                CreateMachineOptions(fingerprint: "fp-1", licenseId: "lic-1"))
        } catch let error as TamgaError {
            thrown = error
        }
        var methods: [String] = []
        for index in 0..<(await performer.requestCount) {
            methods.append(await performer.request(at: index)?.httpMethod ?? "")
        }
        let deletes = methods.filter { $0 == "DELETE" }.count
        return (thrown, deletes)
    }

    @Test("activateMachine deletes the machine on SUSPENDED, EXPIRED and every non-VALID verdict")
    func activationRollsBackOnAnyNonValidVerdict() async throws {
        for code in ["SUSPENDED", "EXPIRED", "PRODUCT_SCOPE_MISMATCH", "OVERDUE", "BANNED"] {
            let outcome = try await activate(code)
            guard case .activationRejected(let reported, _, let rollbackError)? = outcome.error else {
                Issue.record("\(code): expected activationRejected, got \(String(describing: outcome.error))")
                continue
            }
            #expect(reported.wireValue == code)
            #expect(rollbackError == nil, "\(code)")
            #expect(outcome.deletes == 1, "\(code) must delete the machine it created")
        }
    }

    @Test("a VALID reply for another product rolls back as PRODUCT_SCOPE_MISMATCH")
    func activationRollsBackOnAssertionFlip() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.machine)
        await performer.enqueue(body: Self.validation(product: Self.otherProduct))
        await performer.enqueue(status: 204)
        let client = TamgaClient.mocked(performer, productId: Self.product)

        do {
            _ = try await client.activateMachine(CreateMachineOptions(fingerprint: "fp-1", licenseId: "lic-1"))
            Issue.record("must not activate")
        } catch let TamgaError.activationRejected(code, _, rollbackError) {
            #expect(code == .productScopeMismatch)
            #expect(rollbackError == nil)
        }
        #expect(await performer.request(at: 2)?.httpMethod == "DELETE")
    }

    @Test("a failed rollback is reported with the verdict, not swallowed")
    func failedRollbackIsReported() async throws {
        let outcome = try await activate("SUSPENDED", deleteStatus: 500)
        guard case .activationRejected(let code, _, let rollbackError)? = outcome.error else {
            Issue.record("expected activationRejected")
            return
        }
        #expect(code == .suspended)
        #expect(rollbackError != nil)
        #expect("\(outcome.error as Any)".isEmpty == false)
    }

    @Test("an over-limit verdict keeps its own error, and a failed rollback there is reported too")
    func overLimitKeepsItsError() async throws {
        let ok = try await activate("TOO_MANY_MACHINES")
        guard case .machineOverLimit? = ok.error else {
            Issue.record("expected machineOverLimit")
            return
        }
        let failed = try await activate("TOO_MANY_MACHINES", deleteStatus: 500)
        guard case .activationRejected(_, _, let rollbackError)? = failed.error else {
            Issue.record("expected activationRejected")
            return
        }
        #expect(rollbackError != nil)
    }

    @Test("a transport failure during validation still hands the machine back, undeleted")
    func transportFailureKeepsTheMachine() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.machine)
        await performer.enqueue(status: 500, body: "{\"errors\":[{\"code\":\"INTERNAL_SERVER_ERROR\"}]}")
        do {
            _ = try await TamgaClient.mocked(performer).activateMachine(
                CreateMachineOptions(fingerprint: "fp-1", licenseId: "lic-1"))
            Issue.record("must throw")
        } catch let TamgaError.activationValidationFailed(machine, _) {
            #expect(machine.id == "mach-1")
        }
        #expect(await performer.requestCount == 2)
    }

    @Test("reactivation of an existing machine rejects on a non-VALID verdict without deleting it")
    func reactivationNeverDeletesAnExistingMachine() async throws {
        let performer = MockPerformer()
        await performer.enqueue(status: 409, body: SurfaceFixtures.conflict())
        await performer.enqueue(body: SurfaceFixtures.machineList(["fp-1"]))
        await performer.enqueue(body: Self.validation(code: "SUSPENDED", valid: false))
        do {
            _ = try await TamgaClient.mocked(performer).reactivateMachine(
                CreateMachineOptions(fingerprint: "fp-1", licenseId: "lic-1"))
            Issue.record("must throw")
        } catch let TamgaError.activationRejected(code, _, rollbackError) {
            #expect(code == .suspended)
            #expect(rollbackError == nil)
        }
        for index in 0..<(await performer.requestCount) {
            #expect(await performer.request(at: index)?.httpMethod != "DELETE")
        }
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
