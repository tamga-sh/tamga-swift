import Crypto
import Foundation

/// The identity of one installation, for hosts where no hardware id means anything: containers,
/// virtual machines cloned from one image, auto-scaled instances.
///
/// A random id is generated once, stored through an `OfflineStateBackend` and turned into the
/// machine fingerprint. It identifies the stored state, not the hardware: whoever copies that
/// state copies the identity, which is what the heartbeat sequence
/// (`TamgaClient.pingHeartbeat(machineId:identity:)`) lets the server notice.
///
/// Keep one instance per process for one store: heartbeats made through one instance are
/// serialised, so two schedulers cannot send the same sequence value twice. The store is not
/// locked across a heartbeat, so processes that share it must call
/// `pingHeartbeat(machineId:identity:)` under a cross-process lock of their own.
public final class InstallationIdentity: Sendable {
    /// `metadata.fingerprint.scheme` for a machine activated with this identity.
    public static let scheme = "tamga-install-v1"
    /// `metadata.fingerprint.source`.
    public static let source = "installation-id"
    static let recordName = "installation-swift-v1.bin"
    static let lockName = "installation-swift-v1.lock"

    /// The random installation id, a lower-case UUID.
    public let installationId: String
    /// The machine fingerprint derived from the id.
    public let fingerprint: String

    private let state: any OfflineStateBackend
    let gate = AsyncGate()

    /// Loads the identity from `state`, generating and storing one on the first run.
    ///
    /// Give it a store of its own (`fileBackend(directory:)`), not the offline activator's: each
    /// refuses the other's record.
    ///
    /// - Throws: `TamgaInstallationError.unreadableState` if the store holds something else (it
    ///   is never overwritten), or the backend's own error.
    public init(state: any OfflineStateBackend) throws {
        let record: InstallationRecord = try state.withExclusiveAccess {
            if let data = try state.load() { return try InstallationRecord.decode(data) }
            let fresh = InstallationRecord(installationId: UUID().uuidString.lowercased())
            try state.store(try fresh.encoded())
            return fresh
        }
        self.state = state
        self.installationId = record.installationId
        self.fingerprint = Self.fingerprint(forInstallationId: record.installationId)
    }

    /// A file backend for the identity. It can share a directory with the offline activator.
    public static func fileBackend(directory: String) throws -> OfflineFileStateBackend {
        try OfflineFileStateBackend(directory: directory, recordName: recordName, lockName: lockName)
    }

    static func fingerprint(forInstallationId id: String) -> String {
        SHA256.hash(data: Data("\(scheme):\(id)".utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// The sequence last issued for `machineId`; `nil` for another machine, so a re-activation
    /// starts a new sequence instead of presenting an unknown one.
    func storedSequence(for machineId: String) throws -> String? {
        try state.withExclusiveAccess {
            guard let data = try state.load() else { return nil }
            let record = try ownRecord(data)
            return record.machineId == machineId ? record.sequence : nil
        }
    }

    func save(sequence: String, machineId: String) throws {
        try state.withExclusiveAccess {
            // Read first, so a record that is no longer ours is refused rather than replaced.
            var record = try state.load().map(ownRecord)
                ?? InstallationRecord(installationId: installationId)
            record.machineId = machineId
            record.sequence = sequence
            try state.store(try record.encoded())
        }
    }

    /// Decodes `data` and refuses another installation's record.
    private func ownRecord(_ data: Data) throws -> InstallationRecord {
        let record = try InstallationRecord.decode(data)
        guard record.installationId == installationId else {
            throw TamgaInstallationError.unreadableState
        }
        return record
    }
}

/// The stored blob.
private struct InstallationRecord: Codable {
    static let recordKind = "tamga-installation"

    var kind = InstallationRecord.recordKind
    var installationId: String
    var machineId: String?
    var sequence: String?
    var version = 1

    enum CodingKeys: String, CodingKey {
        case kind, sequence
        case installationId = "installation_id"
        case machineId = "machine_id"
        case version = "v"
    }

    init(installationId: String) {
        self.installationId = installationId
    }

    func encoded() throws -> Data {
        try JSONEncoder().encode(self)
    }

    static func decode(_ data: Data) throws -> InstallationRecord {
        guard let record = try? JSONDecoder().decode(InstallationRecord.self, from: data),
              record.kind == recordKind, record.version == 1,
              UUID(uuidString: record.installationId) != nil
        else { throw TamgaInstallationError.unreadableState }
        return record
    }
}

/// A first-in, first-out lock that may be held across an `await`. A cancelled waiter leaves the
/// queue and `acquire` throws `CancellationError`.
actor AsyncGate {
    private var held = false
    private var waiters: [(id: Int, continuation: CheckedContinuation<Void, any Error>)] = []
    private var nextId = 0

    func acquire() async throws {
        try Task.checkCancellation()
        guard held else {
            held = true
            return
        }
        let id = nextId
        nextId += 1
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                if Task.isCancelled {
                    continuation.resume(throwing: CancellationError())
                } else {
                    waiters.append((id, continuation))
                }
            }
        } onCancel: {
            Task { await self.abandon(id) }
        }
    }

    func release() {
        if waiters.isEmpty {
            held = false
        } else {
            waiters.removeFirst().continuation.resume()
        }
    }

    private func abandon(_ id: Int) {
        guard let index = waiters.firstIndex(where: { $0.id == id }) else { return }
        waiters.remove(at: index).continuation.resume(throwing: CancellationError())
    }
}
