import Foundation
import Testing

@testable import Tamga

/// The expectation of a `Detector` case, shared by `detector.json` and the `detect` lists of the Linux trees.
struct DetectExpect: Decodable, Sendable {
    struct Reason: Decodable, Sendable {
        let source: String
        let reason: String
    }

    let fingerprint: String?
    let source: String?
    let strength: String?
    let error: String?
    let reasons: [Reason]?
    let reason: String?
    let reads: Int?

    func check(_ outcome: Result<HardwareFingerprint, any Error>) -> [String] {
        switch outcome {
        case .success(let result):
            guard error == nil else { return ["expected error \(error ?? ""), got a fingerprint"] }
            var problems: [String] = []
            if result.value != fingerprint { problems.append("fingerprint differs") }
            if result.source.label != source { problems.append("source \(result.source.label)") }
            if result.strength.rawValue != strength { problems.append("strength \(result.strength.rawValue)") }
            return problems
        case .failure(let failure):
            return checkFailure(failure as? HardwareFingerprintError)
        }
    }

    private func checkFailure(_ failure: HardwareFingerprintError?) -> [String] {
        switch (error, failure) {
        case ("invalid-namespace", .invalidNamespace?): return []
        case ("invalid-options", .invalidOptions?): return []
        case ("no-usable-source", .noUsableSource(let attempts)?):
            let got = attempts.map { Reason(source: $0.source.label, reason: $0.reason.wire) }
            var problems: [String] = []
            if got.map({ "\($0.source)/\($0.reason)" }) != (reasons ?? []).map({ "\($0.source)/\($0.reason)" }) {
                problems.append("attempts \(got.map { "\($0.source)/\($0.reason)" })")
            }
            if failure?.reason?.wire != reason { problems.append("error reason \(failure?.reason?.wire ?? "nil")") }
            return problems
        default:
            let got = failure.map(String.init(describing:)) ?? "another error"
            return ["expected \(error ?? "a fingerprint"), got \(got)"]
        }
    }
}

@Suite("Hardware vectors: detector")
struct HardwareDetectorVectorTests {
    @Test("the detector gives the vector's outcome over mocked readers", arguments: DetectorCase.all)
    func detector(_ vector: DetectorCase) throws {
        let platform = try #require(HardwarePlatformKind(rawValue: vector.platform))
        var pin: [FingerprintSource]?
        if let labels = vector.sources {
            let parsed = labels.compactMap(FingerprintSource.init(rawValue:))
            guard parsed.count == labels.count else {
                // An unknown label cannot be written in an enum API.
                HWVectors.logSkipped("detector", 1, "\(vector.name): pin has a label this SDK's types cannot express")
                return
            }
            pin = parsed
        }
        let reader = RecordingReader(answers: vector.readers)
        var detector = HardwareFingerprintDetector(namespace: vector.namespace, platform: platform, reader: reader)
            .allowOsInstallIds(vector.allowOsInstallIds)
        if let pin { detector = detector.sources(pin) }

        let outcome = Result { try detector.detect() }

        let problems = vector.expect.check(outcome)
        #expect(problems.isEmpty, "\(problems)")
        if let reads = vector.expect.reads { #expect(reader.readCount == reads) }
    }

    @Test("the detector vectors are loaded")
    func loaded() {
        #expect(DetectorCase.all.count > 90)
    }
}
