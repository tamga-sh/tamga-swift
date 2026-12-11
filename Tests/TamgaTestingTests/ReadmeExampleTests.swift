import Foundation
import Testing

/// The README is part of the security surface: an example that does not compile
/// is a defect. This reads the README and compares its example with the
/// compiled one.
@Suite("README: Testing your integration")
struct ReadmeExampleTests {
    @Test("the testing example is the compiled one, byte for byte")
    func exampleIsCompiled() throws {
        let tests = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        let source = try String(
            contentsOf: tests.appendingPathComponent("ReadmeExample.swift"), encoding: .utf8)
        let compiled = try #require(
            source.components(separatedBy: "// README-BEGIN\n").last?
                .components(separatedBy: "// README-END").first)

        let readme = try String(
            contentsOf: tests.deletingLastPathComponent().deletingLastPathComponent()
                .appendingPathComponent("README.md"), encoding: .utf8)
        let section = try #require(readme.components(separatedBy: "## Testing your integration").last)
        // The section's first Swift block is the Package.swift snippet; the example is the one that imports it.
        let block = try #require(
            section.components(separatedBy: "```swift\n").dropFirst()
                .compactMap { $0.components(separatedBy: "\n```").first }
                .first { $0.contains("import TamgaTesting") })

        #expect(block == compiled.trimmingCharacters(in: .newlines))
    }
}
