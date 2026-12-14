import Foundation

extension OfflineActivator {
    /// Reports the offline state without verifying anything. A damaged record is
    /// `TamgaOfflineError.stateTampered`; an installed bundle that a deactivation already revoked
    /// is `bundleRevoked` (defence in depth: a lost update must not bring it back).
    public func status() throws -> OfflineStatus {
        try locked { _ in
            let record = try load()
            if let installed = record.installed, record.hasTombstone(installed.jti) {
                throw TamgaOfflineError.bundleRevoked
            }
            let pending = record.livePending(now: clock())
            let state: OfflineState
            if record.installed != nil {
                state = .installed
            } else if pending != nil {
                state = .pending
            } else if !record.receipts.isEmpty || !record.tombstones.isEmpty {
                state = .tombstoned
            } else {
                state = .none
            }
            return OfflineStatus(
                state: state, pendingKind: pending?.kind, expiresAt: record.installed?.exp,
                receiptOutstanding: !record.receipts.isEmpty)
        }
    }

    /// Returns the activation or renewal request that is waiting for its bundle, exactly as it
    /// was created (same text, same nonce), so a restart between creating the request and
    /// importing the answer loses nothing. A request waits 30 days, the server's own freshness
    /// window; after that, or with none waiting, this is `TamgaOfflineError.noPendingRequest`.
    public func pendingRequest() throws -> OfflineRequest {
        try locked { _ in
            guard let pending = try load().livePending(now: clock()) else {
                throw TamgaOfflineError.noPendingRequest
            }
            return showAgain(pending.kind, pending.text)
        }
    }

    /// Drops the waiting activation or renewal request, so that the next `createRequest` makes
    /// a new one. Does nothing when none is waiting.
    public func discardPending() throws {
        // Nothing to drop means nothing to lock for: a read never creates the state directory.
        guard try locked({ _ in try load().pending != nil }) else { return }
        try mutating { mark in
            var record = try load()
            guard record.pending != nil else { return }
            record.pending = nil
            try save(record, mark: &mark)
        }
    }

    /// Every deactivation receipt still waiting to be delivered, oldest first. Empty when none
    /// is. A receipt older than seven days is made again before it is returned (same bundle,
    /// fresh nonce and time, at the trusted time) and stored, so none is ever shown stale; if
    /// that cannot be stored the new text is returned all the same.
    public func pendingReceipts() throws -> [OfflineReceipt] {
        guard try locked({ _ in try !load().receipts.isEmpty }) else { return [] }
        return try mutating { mark in
            var record = try load()
            try refreshAndStore(&record, mark: &mark)
            return record.receipts.map { receipt in
                OfflineReceipt(
                    request: showAgain(.deactivate, receipt.text), jti: receipt.jti,
                    licenseId: receipt.licenseId, machineId: receipt.machineId, createdAt: receipt.created)
            }
        }
    }

    /// Forgets the receipt of the bundle with this `jti`. Call it once that receipt has reached
    /// the server (the page confirmed the seat is free). Does nothing when there is no such
    /// receipt.
    public func clearDeactivationReceipt(jti: String) throws {
        guard try locked({ _ in try load().receipts.contains { $0.jti == jti } }) else { return }
        try mutating { mark in
            var record = try load()
            let kept = record.receipts.filter { $0.jti != jti }
            guard kept.count != record.receipts.count else { return }
            record.receipts = kept
            try save(record, mark: &mark)
        }
    }
}
