import Foundation
import Testing

@testable import Tamga

/// `activateMachine` and `reactivateMachine` fail closed.
@Suite("Activation hardening")
struct ActivationHardeningTests {
    static let otherProduct = HardeningTests.otherProduct
    static let product = HardeningTests.product

    static func validation(
        product: String? = HardeningTests.product, code: String = "VALID", valid: Bool = true
    ) -> String {
        HardeningTests.validation(product: product, code: code, valid: valid)
    }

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
            guard case .activationRejected(let reported, _)? = outcome.error else {
                Issue.record("\(code): expected activationRejected, got \(String(describing: outcome.error))")
                continue
            }
            #expect(reported.wireValue == code)
            #expect(outcome.deletes == 1, "\(code) must delete the machine it created")
        }
    }

    @Test("HEARTBEAT_NOT_STARTED keeps the machine and returns as for VALID")
    func heartbeatNotStartedDoesNotRollBack() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.machine)
        await performer.enqueue(body: Self.validation(code: "HEARTBEAT_NOT_STARTED", valid: false))

        let result = try await TamgaClient.mocked(performer).activateMachine(
            CreateMachineOptions(fingerprint: "fp-1", licenseId: "lic-1"))

        #expect(result.meta.code == .heartbeatNotStarted)
        #expect(result.machine.id == "mach-1")
        #expect(await performer.requestCount == 2, "no DELETE was issued")
    }

    @Test("reactivating an existing machine also accepts HEARTBEAT_NOT_STARTED")
    func reactivationAcceptsHeartbeatNotStarted() async throws {
        let performer = MockPerformer()
        await performer.enqueue(status: 409, body: SurfaceFixtures.conflict())
        await performer.enqueue(body: SurfaceFixtures.machineList(["fp-1"]))
        await performer.enqueue(body: Self.validation(code: "HEARTBEAT_NOT_STARTED", valid: false))
        let result = try await TamgaClient.mocked(performer).reactivateMachine(
            CreateMachineOptions(fingerprint: "fp-1", licenseId: "lic-1"))
        #expect(result.meta.code == .heartbeatNotStarted)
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
        } catch let TamgaError.activationRejected(code, _) {
            #expect(code == .productScopeMismatch)
        }
        #expect(await performer.request(at: 2)?.httpMethod == "DELETE")
    }

    @Test("a failed rollback is reported with the verdict, not swallowed")
    func failedRollbackIsReported() async throws {
        let outcome = try await activate("SUSPENDED", deleteStatus: 500)
        guard case .activationRollbackFailed(let code, let detail, _)? = outcome.error else {
            Issue.record("expected activationRollbackFailed, got \(String(describing: outcome.error))")
            return
        }
        #expect(code == .suspended)
        #expect(detail == "d")
        let message = outcome.error?.localizedDescription ?? ""
        #expect(message.contains("ACTIVATION_ROLLBACK_FAILED") && message.contains("SUSPENDED"))
    }

    @Test("an over-limit verdict keeps its own error, and a failed rollback there is reported too")
    func overLimitKeepsItsError() async throws {
        let ok = try await activate("TOO_MANY_MACHINES")
        guard case .machineOverLimit? = ok.error else {
            Issue.record("expected machineOverLimit")
            return
        }
        let failed = try await activate("TOO_MANY_MACHINES", deleteStatus: 500)
        guard case .activationRollbackFailed(let code, _, _)? = failed.error else {
            Issue.record("expected activationRollbackFailed")
            return
        }
        #expect(code == .tooManyMachines)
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
        } catch let TamgaError.activationRejected(code, _) {
            #expect(code == .suspended)
        }
        for index in 0..<(await performer.requestCount) {
            #expect(await performer.request(at: index)?.httpMethod != "DELETE")
        }
    }
}
