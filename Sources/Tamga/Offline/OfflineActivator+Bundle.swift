import Foundation

extension OfflineActivator {
    /// Installs the bundle that answers the pending request.
    ///
    /// The order is fixed and strict: the envelope signature is checked against the compiled-in
    /// key set before anything inside it is decoded; then the bundle is matched to the pending
    /// request (nonce and digest, constant time), screened for replay and for being older than the
    /// installed one, checked against the trusted time, and its licence and machine files go
    /// through the pair verifier with encryption required. Only then is the new state stored,
    /// atomically, and the verified result returned.
    ///
    /// Throws `TamgaOfflineError` for the offline rules (`bundleInvalid`, `noPendingRequest`,
    /// `nonceMismatch`, `bundleRevoked`, `bundleOutdated`, `alreadyInstalled`, `stateTampered`)
    /// and the file verifiers' `TamgaCheckoutError` (`fingerprintMismatch`, `licenseMismatch`,
    /// `expired`, ...) for the rest.
    ///
    /// Only a live (non-retired) key of the trusted set may have signed the bundle; one already
    /// installed is later accepted from any key of the set.
    ///
    /// The receipts of deactivations of the bundle's own machine are dropped in the same write: the
    /// machine is in service again, so a receipt for it must not reach the server.
    ///
    /// The time used is `max(system clock, bundle iat)` and the stored time mark is set to it,
    /// even when that lowers it: importing a renewal is how a device recovers from a clock that
    /// was once set far forward (`clockRollback` at every start).
    public func importBundle(_ bundleText: String) throws -> VerifiedOffline {
        let opened = try openBundle(bundleText, liveOnly: true)
        let payload = opened.payload
        // The refusals need no write, so they are decided on an unlocked read (nothing is created,
        // no lock is taken); the lock is for the write, which re-checks everything on a fresh read.
        let peeked = try locked { _ in try load() }
        if peeked.hasTombstone(payload.meta.jti) { throw TamgaOfflineError.bundleRevoked }
        try checkAgainstState(payload, record: peeked, sys: clock())
        return try mutating { mark in
            var record = try load()
            // Revoked first: a deactivated bundle replayed later must say so, not "no request".
            if record.hasTombstone(payload.meta.jti) { throw TamgaOfflineError.bundleRevoked }
            let sys = clock()  // the one clock read of this call
            try checkAgainstState(payload, record: record, sys: sys)
            let now = max(sys, payload.meta.iat)
            let verified = try verifyPair(payload, now: now)
            record.installed = OfflineStateRecord.Installed(
                bundle: opened.canonical, jti: payload.meta.jti,
                licenseId: payload.data.attributes.licenseId, machineId: payload.data.attributes.machineId,
                iat: payload.meta.iat, exp: verified.bundle.expiresAt)
            record.pending = nil
            // A receipt says "this device has disabled itself"; an activate or renew bundle for the
            // same machine makes that false, so it must no longer be deliverable (A40). Same locked
            // write as the install; other machines' receipts stay.
            record.receipts.removeAll { $0.machineId == payload.data.attributes.machineId }
            record.highWater = now
            try save(record, mark: &mark, resetMark: true)
            return verified
        }
    }

    /// Re-verifies the installed bundle: call it at every start and before every gated feature.
    /// It repeats the signature, account, product and machine checks and verifies the files at
    /// the trusted time, so an expired bundle is `TamgaCheckoutError.expired` and a system clock
    /// set back is `clockRollback`. With nothing installed it is `stateMissing`.
    ///
    /// A success raises the stored time mark to the system time (written at most once a minute).
    /// If that write fails the call fails too: a mark that cannot be kept is a clock check that
    /// silently stopped working.
    public func verifyInstalled() throws -> VerifiedOffline {
        try locked { mark in try verify(load(), mark: &mark, mayRetry: true) }
    }

    /// What the locked re-load found when the time mark was due to be stored.
    private enum StoredMark {
        case raised
        /// Another activator or process installed a different bundle since this call read the
        /// record (a renewal): the fresh record is what to verify.
        case replaced(OfflineStateRecord)
    }

    private func verify(_ record: OfflineStateRecord, mark: inout Int64, mayRetry: Bool) throws -> VerifiedOffline {
        if let installed = record.installed, record.hasTombstone(installed.jti) {
            throw TamgaOfflineError.bundleRevoked
        }
        guard let installed = record.installed else { throw TamgaOfflineError.stateMissing }
        let payload = try openBundle(installed.bundle, liveOnly: false).payload
        let sys = clock()  // the one clock read of this call
        let now = try trustedNow(record, sys: sys, mark: mark)
        if payload.meta.iat > now + Self.issuedSkewSeconds {
            throw TamgaCheckoutError.fileNotYetValid(iat: payload.meta.iat)
        }
        let verified = try verifyPair(payload, now: now)
        guard sys - record.highWater >= Self.highWaterPersistSeconds else {
            mark = max(mark, sys)
            return verified
        }
        switch try raiseStoredMark(to: sys, installed: installed.jti, mark: &mark) {
        case .raised:
            return verified
        case .replaced(let fresh):
            // One retry, no loop: a second change underneath the retry is reported, not chased.
            guard mayRetry else {
                throw TamgaOfflineError.stateBackend(
                    "the installed bundle changed again while it was being verified; call again")
            }
            return try verify(fresh, mark: &mark, mayRetry: false)
        }
    }

    /// Raises the stored time mark on a record loaded *now*, under the store's exclusive access:
    /// the record this call verified may be stale by the time it writes, and writing it back
    /// would undo a deactivation or receipt another activator stored meanwhile. Only the mark
    /// is taken from this call. A bundle revoked in between is `bundleRevoked`, nothing installed
    /// any more is `stateMissing`, and a different installed bundle is handed back to be verified
    /// in its turn; nothing is written in those cases.
    private func raiseStoredMark(to sys: Int64, installed jti: String, mark: inout Int64) throws -> StoredMark {
        try backend.withExclusiveAccess {
            var fresh = try load()
            if let other = fresh.installed, other.jti != jti { return .replaced(fresh) }
            if fresh.hasTombstone(jti) { throw TamgaOfflineError.bundleRevoked }
            guard fresh.installed != nil else { throw TamgaOfflineError.stateMissing }
            fresh.highWater = max(fresh.highWater, sys)
            try save(fresh, mark: &mark)
            return .raised
        }
    }

    // MARK: - Steps

    /// Steps 1 to 3 of the import order: envelope, signature, payload shape, then the checks
    /// against this device's configuration. A bundle signed by a trusted key for another account
    /// or product is `bundleInvalid` (A37): it is not an answer to anything this device asked.
    private func openBundle(_ text: String, liveOnly: Bool) throws -> OfflineBundle.Opened {
        let opened = try OfflineBundle.open(text, keys: trustedKeys, liveOnly: liveOnly)
        let payload = opened.payload
        let attributes = payload.data.attributes
        guard ConstantTime.equals(attributes.accountId, accountId) else {
            throw TamgaOfflineError.bundleInvalid
        }
        guard ConstantTime.equals(attributes.productId, productId) else {
            throw TamgaOfflineError.bundleInvalid
        }
        guard ConstantTime.equals(attributes.fingerprint, fingerprint.value) else {
            throw TamgaCheckoutError.fingerprintMismatch
        }
        if let licenseId, !ConstantTime.equals(attributes.licenseId, licenseId) {
            throw TamgaCheckoutError.licenseMismatch(expected: licenseId, actual: attributes.licenseId)
        }
        return opened
    }

    /// Steps 4 to 6: tombstone, pending request, replay, installed bundle, clock.
    private func checkAgainstState(_ payload: OfflineBundlePayload, record: OfflineStateRecord, sys: Int64) throws {
        let attributes = payload.data.attributes
        guard let pending = record.livePending(now: sys) else { throw TamgaOfflineError.noPendingRequest }
        // A bundle issued before the request existed cannot be its answer.
        guard pending.kind.rawValue == attributes.kind,
              ConstantTime.equals(pending.nonce, attributes.requestNonce),
              ConstantTime.equals(pending.digest, attributes.requestDigest),
              payload.meta.iat >= pending.created - Self.pendingSkewSeconds
        else { throw TamgaOfflineError.nonceMismatch }
        switch payload.kind {
        case .activate:
            if record.installed != nil { throw TamgaOfflineError.alreadyInstalled }
        case .renew:
            guard let installed = record.installed else { throw TamgaOfflineError.stateMissing }
            guard ConstantTime.equals(installed.licenseId, attributes.licenseId),
                  ConstantTime.equals(installed.machineId, attributes.machineId),
                  payload.meta.iat > installed.iat
            else { throw TamgaOfflineError.bundleOutdated }
        case .deactivate:
            throw TamgaOfflineError.bundleInvalid
        }
        // A fresh server-signed bundle is the evidence for the time, so an import does not
        // consult the stored mark: it is the way out of a stuck clockRollback. A bundle issued
        // ahead of the system clock is still refused.
        if payload.meta.iat > sys + Self.issuedSkewSeconds {
            throw TamgaCheckoutError.fileNotYetValid(iat: payload.meta.iat)
        }
    }

    /// Step 7, plus the consistency checks between the signed envelope and the two files it
    /// carries.
    private func verifyPair(_ payload: OfflineBundlePayload, now: Int64) throws -> VerifiedOffline {
        let attributes = payload.data.attributes
        var options = licenseOptions
        options.now = now
        let pair = try TamgaOffline.verifyLicenseAndMachine(
            licenseFile: attributes.licenseFile, machineFile: attributes.machineFile,
            credentials: OfflineCredentials(licenseKey: licenseKey, fingerprint: fingerprint.value),
            signingKeys: trustedKeys, options: options)
        guard ConstantTime.equals(pair.license.license.id, attributes.licenseId),
              ConstantTime.equals(pair.machine.machine.id, attributes.machineId)
        else { throw TamgaOfflineError.bundleInvalid }
        let expiry = pair.machine.claims.exp
        guard expiry == payload.meta.exp else { throw TamgaOfflineError.bundleInvalid }
        return VerifiedOffline(
            license: pair.license, machine: pair.machine,
            bundle: OfflineBundleInfo(
                kind: payload.kind, jti: payload.meta.jti, keyId: payload.meta.kid,
                licenseId: attributes.licenseId, machineId: attributes.machineId,
                issuedAt: payload.meta.iat, expiresAt: expiry))
    }
}
