import Foundation

/// Machine, component and process endpoints.
extension TamgaClient {
    // MARK: - Machines

    /// Registers a machine against a license.
    ///
    /// **Creation does enforce policy limits, but only sometimes.** The
    /// server runs the limit check through the policy's overage strategy: under
    /// `NO_OVERAGE` an over-limit create is refused with a `422` carrying
    /// `MACHINE_LIMIT_EXCEEDED`, `CORE_LIMIT_EXCEEDED`, `MEMORY_LIMIT_EXCEEDED`
    /// or `DISK_LIMIT_EXCEEDED`, while under `ALLOW_ACCESS` /
    /// `ALLOW_1_25X_OVERAGE` the same create succeeds and the limit surfaces
    /// later, at validation. Both paths therefore have to be handled.
    ///
    /// `TamgaError.limitValidationCode` normalizes those create-time codes onto
    /// the validate-time `ValidationCode` vocabulary; `activateMachine` does it
    /// for you, and is the better entry point when the desired behaviour is
    /// "reject an over-limit activation".
    ///
    /// A fingerprint already registered within the policy's uniqueness scope is
    /// refused with `409 FINGERPRINT_TAKEN` before any limit is considered.
    /// That is a re-activation rather than a failure -- see
    /// `reactivateMachine(_:scope:)`, which resolves it into the machine it
    /// names.
    ///
    /// **The SDK records how the fingerprint was derived** under the reserved
    /// `metadata.fingerprint` key: `{"scheme": "custom"}` for a plain string,
    /// `{scheme, source, strength}` for a detected one. A caller whose own
    /// `metadata` already holds a top-level `fingerprint` key is refused with
    /// `HardwareFingerprintMetadataError.reservedKey` before any request is
    /// sent; every other key passes through unchanged.
    public func createMachine(_ options: CreateMachineOptions) async throws -> Machine {
        let data = try await transport.postJSON(["machines"], body: try options.requestBody())
        return Machine.fromResource(
            try Self.decode(DataEnvelope<MachineAttributes>.self, from: data).data)
    }

    /// Deletes a machine, freeing its seat.
    ///
    /// With a licence-key credential this is a seat transfer and can be refused with `422`
    /// `TRANSFER_LIMIT_EXCEEDED` (`TamgaAPIErrorCode.transferLimitExceeded`) once the policy's
    /// `max_transfers_per_year` is reached: the machine and its seat stay, and the error is
    /// thrown as it is, never swallowed. An activation's own rollback of a machine that was never
    /// used is not charged.
    ///
    /// **Not scoped to the caller's own licence.** A licence-key credential
    /// holds `machine.delete` and is in the permitted role set, and no machine
    /// route applies a licence-scope check, so this can delete any machine in
    /// the account. Reported upstream; do not describe this surface as
    /// licence-scoped.
    public func deleteMachine(_ machineId: String) async throws {
        try await transport.delete(["machines", machineId])
    }

    /// Registers a machine and validates the license in one step, rejecting an
    /// over-limit activation from either side of the server's two limit checks.
    ///
    /// This is a composite, not a single endpoint: create, then validate, then
    /// delete on an over-limit verdict. **Both limit paths are live and which
    /// one fires is the policy's choice, not the caller's.** Under `NO_OVERAGE`
    /// the create itself is refused with a `422` limit code and no row is ever
    /// written; under `ALLOW_ACCESS` / `ALLOW_1_25X_OVERAGE` the create succeeds
    /// and only validation reports the limit, so without the rollback that
    /// activation would leave a row behind still consuming a seat. Both surface
    /// here as the same `machineOverLimit`, with the create-time code normalized
    /// onto the validation vocabulary (`MACHINE_LIMIT_EXCEEDED` ->
    /// `TOO_MANY_MACHINES`, `CORE_LIMIT_EXCEEDED` -> `TOO_MANY_CORES`,
    /// `MEMORY_LIMIT_EXCEEDED` -> `TOO_MUCH_MEMORY`, `DISK_LIMIT_EXCEEDED` ->
    /// `TOO_MUCH_DISK`).
    ///
    /// - **Any verdict other than `VALID` rolls the machine back**, except
    ///   `HEARTBEAT_NOT_STARTED`. Not only the over-limit codes: `SUSPENDED`,
    ///   `EXPIRED`, `PRODUCT_SCOPE_MISMATCH` and every other code delete the
    ///   machine this call created and throw
    ///   `TamgaError.activationRejected(code:detail:)`. If the delete itself
    ///   fails, `TamgaError.activationRollbackFailed` carries both failures: the
    ///   machine still exists and holds a seat, so remove it with
    ///   `deleteMachine(_:)`. `HEARTBEAT_NOT_STARTED` keeps the machine and
    ///   returns as for `VALID`: a machine created a moment ago cannot have
    ///   pinged yet, and a policy that requires heartbeats reports that verdict
    ///   on every fresh activation. Start the heartbeat.
    ///   A product pin on the client (`productId`) or `scope.product` makes a
    ///   licence of another product land here as `PRODUCT_SCOPE_MISMATCH`.
    ///
    /// - Throws: `TamgaError.machineOverLimit` if either check reported an
    ///   over-limit condition. On the validate-time path the machine has already
    ///   been deleted by then; on the create-time path no machine was ever
    ///   created, so there is nothing to roll back and no delete is issued.
    ///   Either way the meta says which limit was exceeded.
    ///
    ///   `TamgaError.activationValidationFailed` if the validation call itself
    ///   failed. **The machine is NOT deleted in that case** and is handed back
    ///   on the error, because a network blip is not a verdict about the
    ///   license and deleting on one would destroy a seat for no reason. This
    ///   follows `tamga-go` rather than `tamga-java`: Java rolls back because
    ///   throwing leaves it no way to return the machine, and Swift has one.
    ///
    ///   Any other `TamgaError` from the create is rethrown unchanged --
    ///   notably `409 FINGERPRINT_TAKEN`, which is a re-activation, not a
    ///   limit. Use `reactivateMachine(_:scope:)` if you would rather that case
    ///   resolved to the existing machine than surfaced as an error.
    public func activateMachine(
        _ options: CreateMachineOptions,
        scope: Scope? = nil
    ) async throws -> ActivationResult {
        let machine = try await createMachineNormalizingLimits(options)
        let validation: ValidationResult
        do {
            validation = try await validateById(options.licenseId,
                                                options: ValidateOptions(scope: scope))
        } catch {
            // Deliberately NOT rolled back. Whether the machine is permitted is
            // unknown, and a transient failure is not grounds to destroy a seat
            // the license may well be entitled to. The machine goes back to the
            // caller, who can retry validation or delete it.
            throw TamgaError.activationValidationFailed(machine: machine, underlying: error)
        }

        guard validation.meta.clearsActivation else {
            throw await rollBack(machine, because: validation.meta)
        }
        return ActivationResult(machine: machine, meta: validation.meta)
    }

    /// Deletes the machine this activation created and builds the error to
    /// throw. The rollback failing is reported, never swallowed: the machine
    /// then still holds a seat.
    private func rollBack(_ machine: Machine, because meta: ValidationMeta) async -> TamgaError {
        do {
            try await deleteMachine(machine.id)
        } catch {
            return .activationRollbackFailed(code: meta.code, detail: meta.detail, rollbackError: error)
        }
        if meta.code.isOverLimit { return .machineOverLimit(meta) }
        return .activationRejected(code: meta.code, detail: meta.detail)
    }

    fileprivate func createMachineNormalizingLimits(
        _ options: CreateMachineOptions
    ) async throws -> Machine {
        do {
            return try await createMachine(options)
        } catch let error as TamgaError {
            guard let meta = error.overLimitMeta else { throw error }
            throw TamgaError.machineOverLimit(meta)
        }
    }

    /// Deletes a machine during activation rollback, ignoring a failure to do
    /// so.
    ///
    /// The caller is already throwing; a rollback failure must not mask the
    /// original cause. The worst case is an orphaned machine row an operator
    /// can see and remove, whereas a swallowed root cause leaves nothing to act
    /// on.

    /// Sends a heartbeat ping for a machine.
    ///
    /// Use `HeartbeatScheduler` rather than driving this by hand.
    ///
    /// This is a bare idempotent state write -- an unconditional
    /// `last_heartbeat_at = NOW()` -- so it is retried automatically after a
    /// `429`: a throttled heartbeat that was silently dropped would eventually
    /// push the machine past its window, and under a policy with
    /// `requireHeartbeat` set that is what gets its row culled.
    ///
    /// **The machine this returns is never `.dead`.** The write lands before
    /// the status is derived from it, so the response carries `.alive` or
    /// `.resurrected` -- branching on `.dead` against this call is unreachable
    /// code. A ping against a machine the server does consider dead still
    /// succeeds and revives it; the write carries no resurrection check. The
    /// one response that means the row is gone is a `404`
    /// (`TamgaError.isNotFound`); re-activate on that, and on nothing else.
    public func pingHeartbeat(machineId: String) async throws -> Machine {
        let data = try await transport.postJSON(
            ["machines", machineId, "actions", "ping-heartbeat"], body: nil)
        return Machine.fromResource(
            try Self.decode(DataEnvelope<MachineAttributes>.self, from: data).data)
    }

    /// Resets a machine's heartbeat, returning it to the not-started state.
    ///
    /// **Not callable with a license-key credential.** The server gates this on
    /// the caller's *role*, not on a permission: only admin, developer, product
    /// and environment tokens pass. `AuthTransport.licenseKey`,
    /// `.basicLicenseKey` and any other license-scoped credential always get
    /// `403 FORBIDDEN` here, so do not present it to an embedded client as a
    /// recovery path -- it is not one, even though it is the only server-side
    /// way to unstick a machine whose `heartbeat_jid` is wedged.
    public func resetHeartbeat(machineId: String) async throws -> Machine {
        let data = try await transport.postJSON(
            ["machines", machineId, "actions", "reset-heartbeat"], body: nil)
        return Machine.fromResource(
            try Self.decode(DataEnvelope<MachineAttributes>.self, from: data).data)
    }

    /// Generates a signed offline proof for a machine over the supplied
    /// dataset.
    ///
    /// Verify it later with `MachineProof.verifyV3`, passing the same dataset
    /// in the expectation. Put a fresh verifier nonce in `dataset` so a captured
    /// proof cannot be replayed.
    ///
    /// **Not callable with a license-key credential.** Like `resetHeartbeat`
    /// this is role-gated server-side, and a license-scoped credential is not in
    /// the permitted set -- it always returns `403 FORBIDDEN`, despite holding
    /// the `machine.proofs.generate` permission. Proofs have to be minted by an
    /// admin/developer/product/environment token and shipped to the device.
    public func generateOfflineProof(
        machineId: String,
        dataset: [String: JSONValue] = [:]
    ) async throws -> OfflineProofResult {
        let data = try await transport.postJSON(
            ["machines", machineId, "actions", "generate-offline-proof"],
            body: .object(["meta": .object(["dataset": .object(dataset)])])
        )
        let envelope = try Self.decode(
            DataMetaEnvelope<MachineAttributes, ProofMeta>.self, from: data)
        return OfflineProofResult(machine: Machine.fromResource(envelope.data),
                                  proof: envelope.meta?.proof)
    }

    // MARK: - Components and processes

    /// Registers a component against a machine.
    public func createComponent(_ options: CreateComponentOptions) async throws -> Component {
        let data = try await transport.postJSON(["components"], body: options.requestBody)
        return Component.fromResource(
            try Self.decode(DataEnvelope<ComponentAttributes>.self, from: data).data)
    }

    /// Lists a machine's components, one keyset-paginated page at a time.
    ///
    /// Keyset pagination genuinely works on this route, unlike
    /// `listEntitlements`. When `options.limit` is left at zero the request
    /// still names an explicit page size -- `TamgaClient.defaultPageSize`, the
    /// server maximum -- because the server's own default of 25 is invisible on
    /// the wire and would make `nextCursor` read a full page as a short one and
    /// stop after 25 rows.
    public func listComponents(
        machineId: String,
        options: ListOptions = ListOptions()
    ) async throws -> Page<Component> {
        let data = try await transport.getJSON(["machines", machineId, "components"],
                                               query: Self.pageQuery(options))
        let envelope = try Self.decode(ListEnvelope<ComponentAttributes>.self, from: data)
        return Page(nextCursor: Self.synthesizeCursor(envelope.data, options: options),
                    items: envelope.data.map(Component.fromResource))
    }

    /// Registers a running process against a machine.
    public func createProcess(_ options: CreateProcessOptions) async throws -> MachineProcess {
        let data = try await transport.postJSON(["processes"], body: options.requestBody)
        return MachineProcess.fromResource(
            try Self.decode(DataEnvelope<ProcessAttributes>.self, from: data).data)
    }

    /// Sends a heartbeat ping for a process.
    ///
    /// Use `ProcessHeartbeatScheduler` rather than driving this by hand.
    public func pingProcess(processId: String) async throws -> MachineProcess {
        let data = try await transport.postJSON(
            ["processes", processId, "actions", "ping"], body: nil)
        return MachineProcess.fromResource(
            try Self.decode(DataEnvelope<ProcessAttributes>.self, from: data).data)
    }

    /// Deletes a process registration.
    ///
    /// **Call this when the process exits. Nothing else will.** The server's
    /// process reaper -- the job meant to delete rows whose 30-second heartbeat
    /// window has lapsed -- does not run, so a row this SDK creates and never
    /// deletes stays for good. That matters beyond tidiness: processes count
    /// against `policy.maxProcesses`, so an application that registers a
    /// process per launch and never deletes one walks its own licence into
    /// `TOO_MANY_PROCESSES` after enough restarts, with nothing in the machine
    /// or licence state to explain why.
    ///
    /// `ProcessHeartbeatScheduler.stopAndDelete()` pairs the two calls for the
    /// common case of a scheduler that owns the registration.
    ///
    /// Deleting a process that is already gone is a `404`
    /// (`TamgaError.isNotFound`), which is usually not worth reporting on a
    /// shutdown path.
    public func deleteProcess(_ processId: String) async throws {
        try await transport.delete(["processes", processId])
    }
}
