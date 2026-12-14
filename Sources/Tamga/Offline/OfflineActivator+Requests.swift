import Foundation

extension OfflineActivator {
    /// Builds an activation or renewal request and records it as the pending one.
    ///
    /// It is idempotent: while a request of the same kind is already pending, that same request
    /// is returned (`machine` is not consulted again), so a caller that restarts does not strand
    /// the bundle the customer is about to bring back; `discardPending()` drops one explicitly.
    /// A renewal needs an installed bundle (`stateMissing` otherwise) and an activation is
    /// refused while one is installed (`alreadyInstalled`): renew it or deactivate it first, so a
    /// seat is never silently stranded. Deactivation has its own call,
    /// `createDeactivationReceipt()`: `kind` takes the same enum every SDK uses, but passing
    /// `.deactivate` here is refused at run time with `invalidConfiguration`.
    ///
    /// Outstanding deactivation receipts are never touched, so a device can activate again while
    /// an old seat is still being released.
    ///
    /// An activation can start from a damaged state record (`stateTampered`): that is the
    /// recovery path. It starts from an empty record, exactly as if the file had been deleted:
    /// the time mark (the in-process one too), the revoked-bundle list and every outstanding
    /// receipt are gone (a lost receipt means the vendor frees that seat in the console). The
    /// server's own `offline_ttl` and seat limits bound the rollback this allows, and it adopts
    /// the same machine instead of using a second seat. Nothing else resets a damaged record by
    /// itself.
    public func createRequest(
        _ kind: OfflineRequestKind, machine: OfflineMachineInfo = OfflineMachineInfo()
    ) throws -> OfflineRequest {
        guard kind != .deactivate else {
            throw TamgaOfflineError.invalidConfiguration(
                "createRequest builds activate and renew requests; use createDeactivationReceipt")
        }
        // Refusals and the idempotent re-show write nothing, so they never take the lock.
        if let existing = try requestWithoutWriting(kind) { return existing }
        return try mutating { mark in
            let loaded = try loadForRequest(kind)
            var record = loaded.record
            // A recovery starts from a zero mark, but the in-process one is only replaced once the
            // new record is stored: a recovery that fails must not forget what this process saw.
            var working = loaded.recovered ? 0 : mark
            if kind == .activate, record.installed != nil { throw TamgaOfflineError.alreadyInstalled }
            let now = clock()
            if let pending = record.livePending(now: now), pending.kind == kind {
                return showAgain(kind, pending.text)
            }
            var ids: (license: String?, machine: String?) = (licenseId, nil)
            if kind == .renew {
                guard let installed = record.installed else { throw TamgaOfflineError.stateMissing }
                ids = (installed.licenseId, installed.machineId)
            }
            let fields = try makeFields(
                kind: kind, licenseId: ids.license, machineId: ids.machine, machine: machine, now: now)
            let text = try fields.encode()
            record.pending = OfflineStateRecord.Pending(
                kind: kind, nonce: fields.nonce, digest: Self.digest(of: text), text: text, created: now)
            try save(record, mark: &working)
            mark = working
            return showAgain(kind, text)
        }
    }

    /// Hands this machine's seat back. With a bundle installed it first records the deactivation
    /// locally (the bundle's id joins the revoked list, the bundle is removed and the licence
    /// stops verifying) and only then returns the receipt, so a crash in between leaves the
    /// licence disabled, never the seat held. The customer carries the receipt to the offline
    /// activation page, which releases the seat.
    ///
    /// Receipts are a list, one per deactivated bundle, because replacing an undelivered receipt
    /// would strand its seat: deactivate, activate again and deactivate again gives two receipts,
    /// both in `pendingReceipts()`, each until its `clearDeactivationReceipt(jti:)`. At most 16
    /// wait at once; one more is `receiptLimit` and leaves the installed bundle alone. With
    /// nothing installed the most recent outstanding receipt is returned again (made again first
    /// when it is older than seven days, see `pendingReceipts()`), and with no receipt either it is
    /// `stateMissing`. A renewal still pending is dropped, since nothing is
    /// left to renew.
    public func createDeactivationReceipt() throws -> OfflineRequest {
        let peeked = try locked { _ in try load() }
        guard peeked.installed != nil else {
            // Nothing to write but a refresh of a stale receipt, and that may not even be stored.
            guard !peeked.receipts.isEmpty else { throw TamgaOfflineError.stateMissing }
            // The refreshed record was re-read under the lock: another activator may have cleared
            // the receipt since the peek, which is the same answer as "none outstanding".
            guard let last = try receiptsRefreshed(peeked).receipts.last else { throw TamgaOfflineError.stateMissing }
            return showAgain(.deactivate, last.text)
        }
        guard peeked.receipts.count < OfflineStateRecord.maxReceipts else { throw TamgaOfflineError.receiptLimit }
        let peekedJti = peeked.installed?.jti
        return try mutating { mark in
            var record = try load()
            guard let installed = record.installed else {
                // The seat was handed back between the peek and the lock (by another activator,
                // or a repeat of this call): its receipt is the answer, not an error.
                guard let receipt = record.receipts.last(where: { $0.jti == peekedJti }) else {
                    throw TamgaOfflineError.stateMissing
                }
                return showAgain(.deactivate, receipt.text)
            }
            guard record.receipts.count < OfflineStateRecord.maxReceipts else {
                throw TamgaOfflineError.receiptLimit
            }
            let now = clock()
            let fields = try makeFields(
                kind: .deactivate, licenseId: installed.licenseId, machineId: installed.machineId,
                machine: OfflineMachineInfo(), now: now)
            let text = try fields.encode()
            record.addTombstone(installed.jti)
            record.receipts.append(
                OfflineStateRecord.Receipt(
                    jti: installed.jti, text: text, licenseId: installed.licenseId,
                    machineId: installed.machineId, created: now))
            record.installed = nil
            if record.pending?.kind == .renew { record.pending = nil }
            try save(record, mark: &mark)
            return showAgain(.deactivate, text)
        }
    }

    /// A request that exists or is refused without changing anything: the idempotent re-show of
    /// the pending one, and the refusals (`alreadyInstalled`, `stateMissing`). `nil` means the
    /// caller has to create and store one, under the lock.
    private func requestWithoutWriting(_ kind: OfflineRequestKind) throws -> OfflineRequest? {
        try locked { _ in
            let record = try loadForRequest(kind).record
            if kind == .activate, record.installed != nil { throw TamgaOfflineError.alreadyInstalled }
            if let pending = record.livePending(now: clock()), pending.kind == kind {
                return showAgain(kind, pending.text)
            }
            if kind == .renew, record.installed == nil { throw TamgaOfflineError.stateMissing }
            return nil
        }
    }

    /// `peeked` (read without the lock) with its stale receipts made again. They are stored under
    /// the lock when that can be had; when the lock, the directory or the write is refused (a
    /// read-only volume, a timeout, a file system with no locking) the re-made receipts are
    /// returned from memory and nothing is stored: a receipt must stay deliverable (A36b).
    func receiptsRefreshed(_ peeked: OfflineStateRecord) throws -> OfflineStateRecord {
        var inMemory = peeked
        let mark = locked { $0 }
        guard try refreshStaleReceipts(&inMemory, now: max(clock(), peeked.highWater, mark)) else { return peeked }
        do {
            return try mutating { mark in
                var record = try load()
                try refreshAndStore(&record, mark: &mark)
                return record
            }
        } catch TamgaOfflineError.stateBackend {
            return inMemory
        }
    }

    /// Re-mints what is stale, at the trusted time (never the raw system clock, which a rolled-back
    /// clock would leave behind the stored receipts and re-mint on every call), and stores it. A
    /// receipt is only useful to hand over, so a store that fails is not fatal: the caller still
    /// gets the new text, and the next successful write keeps it.
    func refreshAndStore(_ record: inout OfflineStateRecord, mark: inout Int64) throws {
        let sys = clock()
        let now = max(sys, record.highWater, mark)
        guard try refreshStaleReceipts(&record, now: now) else { return }
        mark = max(mark, sys)  // the new receipt's time becomes part of what this device has seen
        do {
            try save(record, mark: &mark)
        } catch {
            // Deliberately not rethrown (A36): the receipt in `record` is returned either way.
        }
    }

    /// Makes every receipt older than seven days, or dated more than five minutes ahead of the
    /// trusted time, again: a fresh nonce and time, the same `jti`,
    /// licence and machine. Returns whether anything changed (the caller stores the record).
    func refreshStaleReceipts(_ record: inout OfflineStateRecord, now: Int64) throws -> Bool {
        var changed = false
        for index in record.receipts.indices {
            let receipt = record.receipts[index]
            let tooOld = now - receipt.created > OfflineStateRecord.receiptMaxAgeSeconds
            let tooNew = receipt.created - now > OfflineStateRecord.pendingFutureSkewSeconds
            guard tooOld || tooNew else { continue }
            let fields = try makeFields(
                kind: .deactivate, licenseId: receipt.licenseId, machineId: receipt.machineId,
                machine: OfflineMachineInfo(), now: now)
            record.receipts[index].text = try fields.encode()
            record.receipts[index].created = now
            changed = true
        }
        return changed
    }

    /// The record for a request; a damaged one is only forgiven for an activation (see
    /// `createRequest`); the caller resets the in-process mark once the new record is stored.
    private func loadForRequest(
        _ kind: OfflineRequestKind
    ) throws -> (record: OfflineStateRecord, recovered: Bool) {
        do {
            return (try load(), false)
        } catch TamgaOfflineError.stateTampered where kind == .activate {
            return (OfflineStateRecord(), true)
        }
    }

    static func digest(of text: String) -> String {
        OfflineRequest(kind: .activate, text: text, fileName: "", url: nil).digest
    }
}
