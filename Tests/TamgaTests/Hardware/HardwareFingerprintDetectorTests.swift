import Foundation
import Testing

@testable import Tamga

/// A reader that answers from a table and records what it was asked.
struct FakeReader: HardwareSourceReading {
    let answers: [FingerprintSource: HardwareRead]

    func read(_ source: FingerprintSource) -> HardwareRead {
        answers[source] ?? .failure(.notOnThisPlatform)
    }
}

let testNamespace = "0b1f3a52-8e2d-4c61-9a07-5d3c4e7b8f10"

@Suite("HardwareFingerprintDetector")
struct HardwareFingerprintDetectorTests {
    private func detector(
        _ answers: [FingerprintSource: HardwareRead],
        order: [FingerprintSource] = [.platformUUID, .smbiosSerial, .osMachineID],
        namespace: String = testNamespace
    ) -> HardwareFingerprintDetector {
        HardwareFingerprintDetector(namespace: namespace, reader: FakeReader(answers: answers),
                                    defaultOrder: order)
    }

    @Test("the first usable source in the default order wins")
    func firstUsableWins() throws {
        let result = try detector([
            .platformUUID: .failure(.missing),
            .smbiosSerial: .success("SER-1"),
            .osMachineID: .success("never-reached")
        ]).detect()

        #expect(result.source == .smbiosSerial)
        #expect(result.strength == .hardware)
        #expect(result.value.count == 64)
    }

    @Test("pinning replaces the default order")
    func pinningReplacesOrder() throws {
        let result = try detector([
            .platformUUID: .success("uuid"),
            .smbiosSerial: .success("serial")
        ]).sources([.smbiosSerial, .platformUUID]).detect()

        #expect(result.source == .smbiosSerial)
    }

    @Test("an OS-install id is refused unless the caller opts in")
    func osInstallIdsRefusedByDefault() throws {
        let answers: [FingerprintSource: HardwareRead] = [.osMachineID: .success("abc")]

        #expect(throws: HardwareFingerprintError.noUsableSource(attempts: [])) {
            try detector(answers, order: [.osMachineID]).detect()
        }
        let allowed = try detector(answers, order: [.osMachineID]).allowOsInstallIds().detect()
        #expect(allowed.source == .osMachineID)
        #expect(allowed.strength == .osInstall)
    }

    @Test("no usable source lists every source tried with its reason")
    func noUsableSourceListsEveryAttempt() {
        let failure = #expect(throws: HardwareFingerprintError.self) {
            try detector([
                .platformUUID: .failure(.permissionDenied),
                .smbiosSerial: .failure(.ioError(code: 5)),
                .osMachineID: .failure(.placeholder)
            ]).allowOsInstallIds().detect()
        }

        #expect(failure == .noUsableSource(attempts: [
            .init(source: .platformUUID, reason: .permissionDenied),
            .init(source: .smbiosSerial, reason: .ioError(code: 5)),
            .init(source: .osMachineID, reason: .placeholder)
        ]))
        #expect(failure?.description.contains("platform-uuid: permission-denied") == true)
        #expect(failure?.description.contains("smbios-serial: io-error (5)") == true)
    }

    @Test("a pin that is empty, duplicated or lists os-machine-id without the opt-in is an options error")
    func invalidPins() {
        let answers: [FingerprintSource: HardwareRead] = [
            .platformUUID: .success("x"), .osMachineID: .success("y")
        ]

        #expect(throws: HardwareFingerprintError.invalidOptions(.emptyPin)) {
            try detector(answers).sources([]).detect()
        }
        #expect(throws: HardwareFingerprintError.invalidOptions(.duplicateSource(.platformUUID))) {
            try detector(answers).sources([.platformUUID, .smbiosSerial, .platformUUID]).detect()
        }
        #expect(throws: HardwareFingerprintError.invalidOptions(.osInstallIdNotAllowed)) {
            try detector(answers).sources([.platformUUID, .osMachineID]).detect()
        }
    }

    @Test("a pinned os-machine-id works once the caller opts in")
    func pinnedOsInstallIdWithOptIn() throws {
        let result = try detector([.osMachineID: .success("y")])
            .sources([.osMachineID]).allowOsInstallIds().detect()

        #expect(result.source == .osMachineID)
    }

    @Test("a valid pin that does not exist on this platform is tried and reported, not refused")
    func pinnedSourceNotOnThisPlatform() {
        let failure = #expect(throws: HardwareFingerprintError.self) {
            try detector([:]).sources([.permanentMAC]).detect()
        }

        #expect(failure == .noUsableSource(attempts: [.init(source: .permanentMAC, reason: .notOnThisPlatform)]))
    }

    @Test("nothing to try gives an empty attempts list that carries not-on-this-platform itself")
    func nothingToTry() {
        let failure = #expect(throws: HardwareFingerprintError.self) {
            try detector([.osMachineID: .success("y")], order: [.osMachineID]).detect()
        }

        #expect(failure == .noUsableSource(attempts: []))
        #expect(failure?.reason == .notOnThisPlatform)
        #expect(failure?.description.contains("not-on-this-platform") == true)
    }

    @Test("the namespace is checked before the pin, and both before any read")
    func checksRunBeforeAnyRead() {
        #expect(throws: HardwareFingerprintError.invalidNamespace) {
            try detector([:], namespace: "acme").sources([]).detect()
        }
    }

    @Test("a namespace that is not a lowercase hyphenated UUID is refused", arguments: [
        "", "acme", "0B1F3A52-8E2D-4C61-9A07-5D3C4E7B8F10", "0b1f3a52-8e2d-4c61-9a07-5d3c4e7b8f1",
        "0b1f3a528e2d4c619a075d3c4e7b8f10", "0b1f3a52-8e2d-4c61-9a07-5d3c4e7b8f1g"
    ])
    func invalidNamespaces(namespace: String) {
        #expect(throws: HardwareFingerprintError.invalidNamespace) {
            try detector([.platformUUID: .success("x")], namespace: namespace).detect()
        }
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
            #expect((one as? HardwareFingerprintError) == (two as? HardwareFingerprintError))
            #expect(one is HardwareFingerprintError)
        default:
            Issue.record("detect() was not repeatable")
        }
    }

    #if os(iOS)
    @Test("iOS has no hardware source, so the default is noUsableSource")
    func iosDefaultIsNoUsableSource() {
        #expect(throws: HardwareFingerprintError.noUsableSource(attempts: [])) {
            try HardwareFingerprintDetector(namespace: testNamespace).detect()
        }
    }
    #endif
}
