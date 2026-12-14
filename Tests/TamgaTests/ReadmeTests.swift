import Foundation
import Testing

/// The README is part of the security surface: an example that does not compile,
/// or advice that undoes a rule, is a defect. These tests read the README.
@Suite("README")
struct ReadmeTests {
    private func readme() throws -> String {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent("README.md"), encoding: .utf8)
    }

    @Test("the secure-integration example is the compiled one, byte for byte")
    func checklistExampleIsCompiled() throws {
        let source = try String(
            contentsOf: URL(fileURLWithPath: #filePath)
                .deletingLastPathComponent()
                .appendingPathComponent("ReadmeExamples/SecureIntegrationExample.swift"),
            encoding: .utf8)
        let compiled = try #require(
            source.components(separatedBy: "// README-BEGIN\n").last?
                .components(separatedBy: "// README-END").first)

        let readme = try readme()
        let section = try #require(readme.components(separatedBy: "## Secure integration checklist").last)
        let block = try #require(section.components(separatedBy: "```swift\n").dropFirst().first?
            .components(separatedBy: "\n```").first)

        #expect(block == compiled.trimmingCharacters(in: .newlines))
    }

    @Test("the machine-fingerprints example is the compiled one, byte for byte")
    func machineFingerprintsExampleIsCompiled() throws {
        let source = try String(
            contentsOf: URL(fileURLWithPath: #filePath)
                .deletingLastPathComponent()
                .appendingPathComponent("ReadmeExamples/HardwareFingerprintExample.swift"),
            encoding: .utf8)
        let compiled = try #require(
            source.components(separatedBy: "// README-BEGIN\n").last?
                .components(separatedBy: "// README-END").first)

        let readme = try readme()
        let section = try #require(readme.components(separatedBy: "## Machine fingerprints").last)
        let block = try #require(section.components(separatedBy: "```swift\n").dropFirst().first?
            .components(separatedBy: "\n```").first)

        #expect(block == compiled.trimmingCharacters(in: .newlines))
    }

    @Test("the fingerprint-rating example is the compiled one, byte for byte")
    func fingerprintRatingExampleIsCompiled() throws {
        let source = try String(
            contentsOf: URL(fileURLWithPath: #filePath)
                .deletingLastPathComponent()
                .appendingPathComponent("ReadmeExamples/FingerprintProvenanceExample.swift"),
            encoding: .utf8)
        let compiled = try #require(
            source.components(separatedBy: "// README-BEGIN\n").last?
                .components(separatedBy: "// README-END").first)

        let readme = try readme()
        let section = try #require(
            readme.components(separatedBy: "### Reading how the server rated a fingerprint").last)
        let block = try #require(section.components(separatedBy: "```swift\n").dropFirst().first?
            .components(separatedBy: "\n```").first)

        #expect(block == compiled.trimmingCharacters(in: .newlines))
    }

    @Test("the offline-activation example is the compiled one, byte for byte")
    func offlineActivationExampleIsCompiled() throws {
        let source = try String(
            contentsOf: URL(fileURLWithPath: #filePath)
                .deletingLastPathComponent()
                .appendingPathComponent("ReadmeExamples/OfflineActivationExample.swift"),
            encoding: .utf8)
        let compiled = try #require(
            source.components(separatedBy: "// README-BEGIN\n").last?
                .components(separatedBy: "// README-END").first)

        let readme = try readme()
        let section = try #require(readme.components(separatedBy: "## Offline activation (air-gapped devices)").last)
        let block = try #require(section.components(separatedBy: "```swift\n").dropFirst().first?
            .components(separatedBy: "\n```").first)

        #expect(block == compiled.trimmingCharacters(in: .newlines))
    }

    @Test("the README states the residual risk of the sealed offline state")
    func offlineResidualRisk() throws {
        let readme = try readme()
        #expect(readme.contains("does **not** stop the licence holder"))
        #expect(readme.contains("offline_ttl"))
    }

    @Test("the README carries the trust-anchor rule and no fetch-it-again advice")
    func trustAnchorRule() throws {
        let readme = try readme()
        #expect(readme.contains("must never merge keys fetched at"))
        #expect(readme.contains("compiled into your build"))
        #expect(!readme.contains("Refresh the key set"))
        #expect(!readme.contains("pinning is usually the right answer"))
        // The old example called a signature that does not exist.
        #expect(!readme.contains("activateMachine(\n    licenseId:"))
        #expect(!readme.contains("licenseId: licenseId, options: .init"))
    }
}
