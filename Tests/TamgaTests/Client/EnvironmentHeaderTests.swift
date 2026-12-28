import Foundation
import Testing

@testable import Tamga

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

@Suite("Tamga-Environment header")
struct EnvironmentHeaderTests {
    private func client(_ performer: MockPerformer, environment: String?) -> TamgaClient {
        TamgaClient(
            accountId: "acct-123", auth: .licenseKey("lic-abc"), host: "https://api.example.test",
            maxRetries: 0, performer: performer, jitterMilliseconds: { 0 },
            environment: environment)
    }

    @Test("a configured environment travels with the request")
    func sendsTheHeader() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.license)

        _ = try await client(performer, environment: "staging").checkIn("lic-1")

        let request = await performer.request(at: 0)
        #expect(request?.value(forHTTPHeaderField: "Tamga-Environment") == "staging")
    }

    @Test("no environment, or an empty one, sends no header", arguments: [String?.none, ""])
    func sendsNoHeader(environment: String?) async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.license)

        _ = try await client(performer, environment: environment).checkIn("lic-1")

        let request = await performer.request(at: 0)
        #expect(request?.value(forHTTPHeaderField: "Tamga-Environment") == nil)
    }

    @Test("the anonymous health probe names no environment")
    func healthSendsNoHeader() async {
        let performer = MockPerformer()
        await performer.enqueue(body: "{}")

        // Only the request matters here, not whether the stub decodes as a health report.
        _ = try? await client(performer, environment: "staging").health()

        let request = await performer.request(at: 0)
        #expect(request != nil)
        #expect(request?.value(forHTTPHeaderField: "Tamga-Environment") == nil)
    }

    @Test("an error carries the environment the server echoed")
    func errorMetadataCarriesTheEnvironment() async throws {
        let performer = MockPerformer()
        await performer.enqueue(
            status: 403, body: #"{"errors":[{"status":"403","code":"ENVIRONMENT_FORBIDDEN"}]}"#,
            headers: ["Tamga-Environment": "staging"])

        let error = await #expect(throws: TamgaError.self) {
            _ = try await client(performer, environment: "staging").checkIn("lic-1")
        }

        guard case .api(let apiError)? = error else {
            Issue.record("expected .api")
            return
        }
        #expect(apiError.responseMetadata.tamgaEnvironment == "staging")
    }
}
