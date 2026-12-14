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
/// Calls made through one `OfflineActivator` are serialised. Every read-modify-write of the record
/// runs inside `withExclusiveAccess`, so two activators (or processes) sharing one store cannot
/// lose each other's updates.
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

    /// Runs `body` while no other activator or process uses the same store: the whole
    /// load-change-store of a record happens inside it, so a deactivation cannot be overwritten
    /// by a slower writer that loaded the record before it. `body` calls `load()` and `store(_:)`
    /// of this same backend, so the lock must not be taken again inside them.
    ///
    /// A backend that several processes (or several `OfflineActivator`s) can reach must really
    /// exclude them: the file backend takes an exclusive `flock` on a sibling lock file, a
    /// keychain backend would use its own mutex or a keychain transaction. A backend owned by one
    /// activator and one process has nothing to exclude and says so explicitly by calling
    /// `withoutExclusion(_:)`; there is deliberately no default, so a custom backend
    /// cannot lose updates by forgetting this requirement.
    func withExclusiveAccess<Result>(_ body: () throws -> Result) throws -> Result
}

extension OfflineStateBackend {
    /// The explicit opt-out for `withExclusiveAccess`: runs `body` with no exclusion at all, not
    /// between processes and not between activators of one process either. Correct only for a
    /// store that exactly one `OfflineActivator` ever uses.
    public func withoutExclusion<Result>(_ body: () throws -> Result) rethrows -> Result {
        try body()
    }
}

/// Keeps the record in memory only: for tests and examples. A real application loses its
/// trusted-time mark with the process.
public final class OfflineMemoryStateBackend: OfflineStateBackend {
    private let record = Mutex<Data?>(nil)
    private let access = Mutex<Void>(())

    public init() {}

    public func load() throws -> Data? {
        record.withLock { $0 }
    }

    public func store(_ data: Data) throws {
        record.withLock { $0 = data }
    }

    public func withExclusiveAccess<Result>(_ body: () throws -> Result) throws -> Result {
        try access.withLock { _ in try body() }
    }
}
