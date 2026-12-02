import Foundation
import Testing

@testable import Tamga

@Suite("Hardware vectors: Linux trees")
struct HardwareLinuxTreeTests {
    private static let base: URL = {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("tamga-hw-trees-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }()

    @Test("the Linux tree manifests are loaded")
    func loaded() {
        #expect(LinuxTree.all.count == 109)
    }

    @Test("each source's Linux reader gives the manifest's result", arguments: LinuxTree.all)
    func sourceResults(_ tree: LinuxTree) throws {
        let root = try tree.materialise(under: Self.base)
        defer { try? FileManager.default.removeItem(at: root) }
        let reader = LinuxFileReader(root: root.path)

        for (label, expect) in tree.expect {
            let source = try #require(FingerprintSource(rawValue: label))
            let result = reader.read(source)
            #expect(expect.matches(result), "\(label): got \(result.summary)")
        }
    }

    @Test("detect() over each tree gives the manifest's outcome",
          arguments: LinuxTree.all.filter { !($0.detect ?? []).isEmpty })
    func detectOutcomes(_ tree: LinuxTree) throws {
        let root = try tree.materialise(under: Self.base)
        defer { try? FileManager.default.removeItem(at: root) }

        for entry in tree.detect ?? [] {
            var pin: [FingerprintSource]?
            if let labels = entry.sources {
                let parsed = labels.compactMap(FingerprintSource.init(rawValue:))
                guard parsed.count == labels.count else {
                    HWVectors.logSkipped("linux-tree", 1, "\(tree.name)/\(entry.name): unknown pin label")
                    continue
                }
                pin = parsed
            }
            var detector = HardwareFingerprintDetector(
                namespace: entry.namespace, platform: .linux, reader: LinuxFileReader(root: root.path))
                .allowOsInstallIds(entry.allowOsInstallIds)
            if let pin { detector = detector.sources(pin) }

            let problems = entry.expect.check(Result { try detector.detect() })
            #expect(problems.isEmpty, "\(tree.name)/\(entry.name): \(problems)")
        }
    }
}
