import Foundation
import Testing

@testable import Tamga

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

private struct StoreFailure: Error {}

/// Serves the stored record and refuses every write once `failWrites` is set.
private final class FlakyBackend: OfflineStateBackend, @unchecked Sendable {
    private let memory = OfflineMemoryStateBackend()
    private let lock = NSLock()
    private var failing = false

    func failWrites() { lock.withLock { failing = true } }
    func load() throws -> Data? { try memory.load() }

    func store(_ data: Data) throws {
        if lock.withLock({ failing }) { throw StoreFailure() }
        try memory.store(data)
    }

    func withExclusiveAccess<Result>(_ body: () throws -> Result) throws -> Result {
        try memory.withExclusiveAccess(body)
    }
}

private actor SequenceLog {
    private(set) var sequences: [HeartbeatSequence] = []
    private(set) var machines = 0
    private(set) var failures = 0

    func record(_ sequence: HeartbeatSequence) { sequences.append(sequence) }

    func record(_ machine: Machine?, _ error: (any Error)?) {
        if machine != nil { machines += 1 }
        if error != nil { failures += 1 }
    }
}

private func reply(_ sequence: String, _ status: String) -> String {
    """
    {"data":{"id":"mach-1","type":"machines","attributes":{"heartbeat_status":"ALIVE"}},\
    "meta":{"sequence":"\(sequence)","sequence_status":"\(status)"}}
    """
}

private func meta(_ performer: MockPerformer, request index: Int) async throws -> [String: Any] {
    let body = await performer.requestBody(at: index)
    let object = try #require(try JSONSerialization.jsonObject(with: Data(body.utf8)) as? [String: Any])
    return try #require(object["meta"] as? [String: Any])
}

@Suite("Installation identity")
struct InstallationIdentityTests {
    @Test("the shared fingerprint vector")
    func sharedVector() {
        #expect(InstallationIdentity.fingerprint(forInstallationId: "2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00")
            == "2b573eac3c2c555872209a38c5f52d28c0d74ec4d040e8a855039484e0b4b186")
    }

    @Test("the id is generated once and then loaded")
    func persists() throws {
        let store = OfflineMemoryStateBackend()

        let first = try InstallationIdentity(state: store)
        let second = try InstallationIdentity(state: store)

        #expect(first.installationId == second.installationId)
        #expect(first.installationId == first.installationId.lowercased())
        #expect(UUID(uuidString: first.installationId) != nil)
        #expect(first.fingerprint == InstallationIdentity.fingerprint(forInstallationId: first.installationId))
    }

    @Test("a record that is not ours is refused and left as it was")
    func refusesForeignRecord() throws {
        let store = OfflineMemoryStateBackend()
        try store.store(Data("something else".utf8))

        #expect(throws: TamgaInstallationError.self) { try InstallationIdentity(state: store) }
        #expect(try store.load() == Data("something else".utf8))
    }

    @Test("the file backend shares a directory with the offline record")
    func fileBackendUsesItsOwnName() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("tamga-install-\(UUID().uuidString)").path
        defer { try? FileManager.default.removeItem(atPath: directory) }

        let backend = try InstallationIdentity.fileBackend(directory: directory)
        let identity = try InstallationIdentity(state: backend)

        #expect(try FileManager.default.contentsOfDirectory(atPath: directory)
            .contains("installation-swift-v1.bin"))
        #expect(try InstallationIdentity(state: backend).installationId == identity.installationId)
    }

    @Test("activation sends the derived fingerprint and its provenance")
    func activationMetadata() async throws {
        let identity = try InstallationIdentity(state: OfflineMemoryStateBackend())
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.machine)

        _ = try await TamgaClient.mocked(performer).createMachine(
            CreateMachineOptions(installationIdentity: identity, licenseId: "lic-1"))

        let body = await performer.requestBody(at: 0)
        #expect(body.contains(identity.fingerprint))
        #expect(body.contains("tamga-install-v1"))
        #expect(body.contains("installation-id"))
    }

    @Test("a changed fingerprint is reported as the vendor's own")
    func changedFingerprintIsCustom() throws {
        let identity = try InstallationIdentity(state: OfflineMemoryStateBackend())
        var options = CreateMachineOptions(installationIdentity: identity, licenseId: "lic-1")
        options.fingerprint = "mine"

        let entry = options.origin.metadataEntry(forFingerprint: options.fingerprint)

        #expect(entry == .object(["scheme": .string("custom")]))
    }
}

@Suite("Installation identity storage")
struct InstallationStorageTests {
    @Test("saving a sequence does not replace a record that is no longer ours")
    func saveRefusesAForeignRecord() throws {
        let store = OfflineMemoryStateBackend()
        let identity = try InstallationIdentity(state: store)
        try store.store(Data("something else".utf8))

        #expect(throws: TamgaInstallationError.self) {
            try identity.save(sequence: "seq-1", machineId: "mach-1")
        }
        #expect(try store.load() == Data("something else".utf8))
    }

    @Test("another installation's record is neither read nor replaced")
    func refusesAnotherInstallationsRecord() throws {
        let store = OfflineMemoryStateBackend()
        let identity = try InstallationIdentity(state: store)
        let other = OfflineMemoryStateBackend()
        _ = try InstallationIdentity(state: other)
        let foreign = try #require(try other.load())
        try store.store(foreign)

        #expect(throws: TamgaInstallationError.self) {
            _ = try identity.storedSequence(for: "mach-1")
        }
        #expect(throws: TamgaInstallationError.self) {
            try identity.save(sequence: "seq-1", machineId: "mach-1")
        }
        let after = try store.load()
        #expect(after == foreign)
    }

    @Test("a cancelled waiter leaves the gate usable", .timeLimit(.minutes(1)))
    func cancelledWaiterLeavesTheGate() async throws {
        let gate = AsyncGate()
        try await gate.acquire()
        let waiter = Task { try await gate.acquire() }
        waiter.cancel()

        await #expect(throws: CancellationError.self) { try await waiter.value }

        await gate.release()
        try await gate.acquire()
        await gate.release()
    }
}

@Suite("Heartbeat sequence")
struct HeartbeatSequenceTests {
    @Test("the first ping sends null, the next one the stored value")
    func advancesTheSequence() async throws {
        let store = OfflineMemoryStateBackend()
        let performer = MockPerformer()
        await performer.enqueue(body: reply("seq-1", "ENROLLED"))
        await performer.enqueue(body: reply("seq-2", "OK"))
        let client = TamgaClient.mocked(performer)

        let first = try await client.pingHeartbeat(
            machineId: "mach-1", identity: InstallationIdentity(state: store))
        // A new instance stands for a restarted process: only the store carries over.
        let second = try await client.pingHeartbeat(
            machineId: "mach-1", identity: InstallationIdentity(state: store))

        #expect(first.sequence == HeartbeatSequence(value: "seq-1", status: .enrolled))
        #expect(second.sequence == HeartbeatSequence(value: "seq-2", status: .ok))
        #expect(second.sequence?.isOK == true)

        let sentFirst = try await meta(performer, request: 0)
        let sentSecond = try await meta(performer, request: 1)
        let firstIsNull = sentFirst["sequence"] is NSNull
        #expect(firstIsNull)
        #expect(sentSecond["sequence"] as? String == "seq-1")
        let boot = try #require(sentFirst["boot"] as? String)
        #expect(boot == sentSecond["boot"] as? String)
        #expect((16...64).contains(boot.count))
        #expect(boot.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") })
    }

    @Test("another machine starts its own sequence")
    func sequenceIsPerMachine() async throws {
        let identity = try InstallationIdentity(state: OfflineMemoryStateBackend())
        let performer = MockPerformer()
        await performer.enqueue(body: reply("seq-1", "ENROLLED"))
        let client = TamgaClient.mocked(performer)

        _ = try await client.pingHeartbeat(machineId: "mach-1", identity: identity)
        _ = try await client.pingHeartbeat(machineId: "mach-2", identity: identity)

        let sent = try await meta(performer, request: 1)
        let isNull = sent["sequence"] is NSNull
        #expect(isNull)
    }

    @Test("a suspicious status is returned, not thrown")
    func surfacesStatus() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: reply("seq-9", "REGRESSED"))

        let ping = try await TamgaClient.mocked(performer).pingHeartbeat(
            machineId: "mach-1", identity: InstallationIdentity(state: OfflineMemoryStateBackend()))

        #expect(ping.sequence?.status == .regressed)
        #expect(ping.sequence?.isOK == false)
    }

    @Test("a server without sequences leaves the store alone")
    func toleratesAnOldServer() async throws {
        let store = OfflineMemoryStateBackend()
        let identity = try InstallationIdentity(state: store)
        let before = try store.load()
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.machine)

        let ping = try await TamgaClient.mocked(performer)
            .pingHeartbeat(machineId: "mach-1", identity: identity)

        #expect(ping.sequence == nil)
        #expect(try store.load() == before)
    }

    @Test("without an identity the ping has no body")
    func plainPingIsUnchanged() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: Fixtures.machine)

        _ = try await TamgaClient.mocked(performer).pingHeartbeat(machineId: "mach-1")

        let request = await performer.request(at: 0)
        #expect(request?.httpBody == nil)
    }

    @Test("an unsaved sequence is an error that still carries the reply")
    func reportsAFailedSave() async throws {
        let store = FlakyBackend()
        let identity = try InstallationIdentity(state: store)
        store.failWrites()
        let performer = MockPerformer()
        await performer.enqueue(body: reply("seq-1", "ENROLLED"))

        let error = await #expect(throws: TamgaInstallationError.self) {
            try await TamgaClient.mocked(performer).pingHeartbeat(machineId: "mach-1", identity: identity)
        }

        guard case .sequenceNotSaved(let machine, let sequence, _)? = error else {
            Issue.record("expected sequenceNotSaved")
            return
        }
        #expect(machine.id == "mach-1")
        #expect(sequence.value == "seq-1")
    }

    @Test("the scheduler reports the sequence before the tick")
    func schedulerReportsSequence() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: reply("seq-1", "DUPLICATE"))
        let log = SequenceLog()
        let scheduler = HeartbeatScheduler(
            client: TamgaClient.mocked(performer), machineId: "mach-1",
            identity: try InstallationIdentity(state: OfflineMemoryStateBackend()),
            onTick: { await log.record($0, $1) },
            onSequence: { await log.record($0) })

        await scheduler.tick()

        #expect(await log.sequences.map(\.status) == [.duplicate])
        #expect(await log.machines == 1)
        #expect(await log.failures == 0)
    }

    @Test("the scheduler hands a failed save to both callbacks")
    func schedulerReportsFailedSave() async throws {
        let store = FlakyBackend()
        let identity = try InstallationIdentity(state: store)
        store.failWrites()
        let performer = MockPerformer()
        await performer.enqueue(body: reply("seq-1", "OK"))
        let log = SequenceLog()
        let scheduler = HeartbeatScheduler(
            client: TamgaClient.mocked(performer), machineId: "mach-1", identity: identity,
            onTick: { await log.record($0, $1) },
            onSequence: { await log.record($0) })

        await scheduler.tick()

        #expect(await log.sequences.count == 1)
        #expect(await log.machines == 1)
        #expect(await log.failures == 1)
    }

    @Test("clone detection is decoded from a machine")
    func decodesCloneAttributes() async throws {
        let performer = MockPerformer()
        await performer.enqueue(body: """
        {"data":{"id":"mach-1","type":"machines","attributes":{"clone_status":"SUSPECTED",\
        "clone_detected_at":"2026-12-01T10:00:00Z","sequence_duplicate_count":3,\
        "fingerprint_strength":"INSTALLATION"}}}
        """)

        let machine = try await TamgaClient.mocked(performer).pingHeartbeat(machineId: "mach-1")

        #expect(machine.cloneStatus == .suspected)
        #expect(machine.cloneDetectedAt != nil)
        #expect(machine.sequenceDuplicateCount == 3)
        #expect(machine.fingerprintStrength == .installation)
        #expect(ValidationCode(wireValue: "CLONE_DETECTED") == .cloneDetected)
        #expect(ValidationCode.cloneDetected.isReachable)
    }
}
