import Foundation
import Synchronization

/// Where the sealed offline-activation state record lives.
///
/// The record is opaque bytes, already encrypted and authenticated: a backend only has to keep
/// them and give them back. The default is `OfflineFileStateBackend`. An application can plug in
/// the system keychain (or any store) by implementing this protocol; a store the user cannot
/// copy or restore from a backup closes the "restore an older state file" gap that a plain file
/// leaves open. See the README's "Offline activation" section for what the sealing does and does
/// not protect against.
///
/// Calls made through one `OfflineActivator` are serialised. Two activators (or processes)
/// sharing one store are not coordinated.
public protocol OfflineStateBackend: Sendable {
    /// Returns the stored record, or `nil` when nothing has been stored yet.
    ///
    /// Throw `TamgaOfflineError.stateTampered` for a store that holds something that cannot be
    /// a record (not a plain file, absurdly large); any other failure is
    /// `TamgaOfflineError.stateBackend(_:)`.
    func load() throws -> Data?

    /// Replaces the record. It must be atomic: after a crash a later `load()` returns the old
    /// record or the new one, never a mixture.
    func store(_ data: Data) throws
}

/// Keeps the record in memory only: for tests and examples. A real application loses its
/// trusted-time mark with the process.
public final class OfflineMemoryStateBackend: OfflineStateBackend {
    private let record = Mutex<Data?>(nil)

    public init() {}

    public func load() throws -> Data? {
        record.withLock { $0 }
    }

    public func store(_ data: Data) throws {
        record.withLock { $0 = data }
    }
}
