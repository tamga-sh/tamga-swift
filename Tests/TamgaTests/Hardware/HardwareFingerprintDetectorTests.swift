import Foundation
import Testing

@testable import Tamga

/// A reader that answers from a table.
struct FakeReader: HardwareSourceReading {
    let answers: [FingerprintSource: HardwareRead]

    func read(_ source: FingerprintSource) -> HardwareRead {
        answers[source] ?? .failure(.notOnThisPlatform)
    }
}

let testNamespace = "0b1f3a52-8e2d-4c61-9a07-5d3c4e7b8f10"

/// Behaviour the shared vectors do not pin: value semantics, redaction and the real machine.
@Suite("HardwareFingerprintDetector")
struct HardwareFingerprintDetectorTests {
    private func detector(
        _ answers: [FingerprintSource: HardwareRead],
        platform: HardwarePlatformKind = .macos,
        namespace: String = testNamespace
    ) -> HardwareFingerprintDetector {
        HardwareFingerprintDetector(namespace: namespace, platform: platform, reader: FakeReader(answers: answers))
    }

    @Test("the same machine gives the same value, and another namespace gives another")
    func namespaceSeparatesVendors() throws {
        let answers: [FingerprintSource: HardwareRead] = [.platformUUID: .success("uuid")]
        let first = try detector(answers).detect()
        let again = try detector(answers).detect()
        let other = try detector(answers, namespace: "9c7f3a52-8e2d-4c61-9a07-5d3c4e7b8f10").detect()

        #expect(first == again)
        #expect(first.value != other.value)
    }

    @Test("builder methods return a new detector and leave the original alone")
    func buildersAreValueSemantics() {
        let base = detector([.platformUUID: .success("x"), .smbiosSerial: .success("y")])
        let pinned = base.sources([.smbiosSerial])

        #expect((try? base.detect())?.source == .platformUUID)
        #expect((try? pinned.detect())?.source == .smbiosSerial)
    }

    @Test("a result and an error never show the raw value")
    func redaction() throws {
        let raw = "C02XQ0FQJGH5-SECRET"
        let result = try detector([.platformUUID: .success(raw)]).detect()
        let formatted = [String(describing: result), String(reflecting: result), "\(result)"]
        #expect(formatted.allSatisfy { !$0.contains(raw) && !$0.contains(result.value) })
        #expect(formatted[0].contains("platform-uuid") && formatted[0].contains("hardware"))

        let failure = #expect(throws: HardwareFingerprintError.self) {
            try detector([.platformUUID: .failure(.missing)]).detect()
        }
        #expect(failure.map { !String(describing: $0).contains(raw) } == true)
    }

    @Test("errors describe themselves without a value")
    func errorDescriptions() {
        #expect(HardwareFingerprintError.invalidNamespace.description.contains("UUID"))
        #expect(HardwareFingerprintError.invalidOptions(.emptyPin).description.contains("empty"))
        #expect(HardwareFingerprintError.invalidOptions(.duplicateSource(.permanentMAC)).description
            .contains("permanent-mac"))
        #expect(HardwareFingerprintError.invalidOptions(.osInstallIdNotAllowed).description
            .contains("allowOsInstallIds"))
        #expect(HardwareFingerprintError.noUsableSource(attempts: []).description.contains("not-on-this-platform"))
        let listed = HardwareFingerprintError.noUsableSource(attempts: [
            .init(source: .smbiosSerial, reason: .ioError(code: 5)),
            .init(source: .platformUUID, reason: .missing)
        ])
        #expect(listed.description.contains("smbios-serial: io-error (5)"))
        #expect(listed.description.contains("platform-uuid: missing"))
        #expect(listed.errorDescription == listed.description)
        #expect(listed.reason == nil)
    }

    @Test("every reason and source has a stable wire string")
    func wireStrings() {
        #expect(FingerprintSource.allCases.map(\.label) == [
            "smbios-system-uuid", "smbios-serial", "platform-uuid", "boot-disk-serial", "permanent-mac",
            "os-machine-id"
        ])
        #expect(FingerprintStrength.allCases.map(\.rawValue) == ["hardware", "hardware-weak", "os-install"])
        #expect([HardwareUnavailableReason.notOnThisPlatform, .permissionDenied, .missing, .placeholder,
                 .ioError(code: 1)].map(\.wire)
            == ["not-on-this-platform", "permission-denied", "missing", "placeholder", "io-error"])
    }

    @Test("the client uses its account id as the namespace unless one is given")
    func clientNamespace() {
        let slugClient = TamgaClient.mocked(MockPerformer())

        #expect(throws: HardwareFingerprintError.invalidNamespace) { try slugClient.detectFingerprint() }
        #expect(throws: HardwareFingerprintError.invalidNamespace) {
            try slugClient.detectFingerprint(HardwareFingerprintOptions(namespace: "Not-A-UUID"))
        }
        #expect(throws: HardwareFingerprintError.invalidOptions(.emptyPin)) {
            try slugClient.detectFingerprint(HardwareFingerprintOptions(namespace: testNamespace, sources: []))
        }
        #expect(throws: HardwareFingerprintError.invalidOptions(.osInstallIdNotAllowed)) {
            try slugClient.detectFingerprint(
                HardwareFingerprintOptions(namespace: testNamespace, sources: [.osMachineID]))
        }
    }
}

@Suite("Real machine smoke")
struct HardwareSmokeTests {
    @Test("detect() twice returns the same value, or names a reason for every source tried")
    func detectIsStableOrExplained() {
        let detector = HardwareFingerprintDetector(namespace: testNamespace)
        let first = Result { try detector.detect() }
        let second = Result { try detector.detect() }

        switch (first, second) {
        case (.success(let one), .success(let two)):
            #expect(one == two)
            #expect(one.value.count == 64)
        case (.failure(let one), .failure(let two)):
            #expect(one is HardwareFingerprintError)
            #expect((one as? HardwareFingerprintError) == (two as? HardwareFingerprintError))
        default:
            Issue.record("detect() was not repeatable")
        }
    }

    /// What each source gives on the machine running the tests, by label and outcome only (never a
    /// value). CI logs this so a source is only claimed to read when the log shows it.
    @Test("each source on this machine gives a value or one reason, and the log says which")
    func perSourceOutcomes() {
        let reader = PlatformReader()
        for source in FingerprintSource.allCases {
            let outcome = reader.read(source)
            switch outcome {
            case .success(let value):
                print("hardware smoke [\(HardwarePlatformKind.current.rawValue)] \(source.label): ok")
                #expect(!value.isEmpty)
            case .failure(let reason):
                print("hardware smoke [\(HardwarePlatformKind.current.rawValue)] \(source.label): \(reason.wire)")
            }
            #expect(outcome == reader.read(source), "\(source.label) is not repeatable")
        }
    }

    #if os(macOS)
    /// `platform-uuid` exists on every Mac and VM. The serial does not (a Mac VM or a Mac without one has
    /// none), so it is asserted only where the CI log showed it reading: the GitHub macOS runner.
    @Test("macOS reads platform-uuid, and smbios-serial on the CI runner, without privilege")
    func macOSReadsBothSources() {
        let reader = PlatformReader()
        let onRunner = ProcessInfo.processInfo.environment["GITHUB_ACTIONS"] == "true"

        for source in onRunner ? [FingerprintSource.platformUUID, .smbiosSerial] : [.platformUUID] {
            guard case .success(let value) = reader.read(source) else {
                Issue.record("\(source.label) did not read on macOS")
                continue
            }
            #expect(!value.isEmpty)
        }
    }

    @Test("macOS reads a hardware source without privilege")
    func macOSReadsAHardwareSource() throws {
        let result = try HardwareFingerprintDetector(namespace: testNamespace).detect()

        #expect([FingerprintSource.platformUUID, .smbiosSerial].contains(result.source))
        #expect(result.strength == .hardware)
    }
    #endif

    #if os(iOS)
    /// The iOS Simulator log shows `os-machine-id` reading (the Simulator has a vendor id).
    @Test("iOS reads its OS-install id once the caller opts in")
    func iosReadsTheVendorIdWithOptIn() throws {
        let result = try HardwareFingerprintDetector(namespace: testNamespace).allowOsInstallIds().detect()

        #expect(result.source == .osMachineID)
        #expect(result.strength == .osInstall)
    }

    @Test("iOS has no hardware source, so the default is noUsableSource with nothing tried")
    func iosDefaultIsNoUsableSource() {
        let failure = #expect(throws: HardwareFingerprintError.self) {
            try HardwareFingerprintDetector(namespace: testNamespace).detect()
        }
        #expect(failure == .noUsableSource(attempts: []))
    }
    #endif
}
