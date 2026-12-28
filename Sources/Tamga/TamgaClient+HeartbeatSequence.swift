import Foundation

extension TamgaClient {
    /// Sent with every sequenced heartbeat so the server can tell a retry by this process from a
    /// second running copy. Random per process start and never stored.
    static let bootNonce: String = {
        var generator = SystemRandomNumberGenerator()
        let bytes = (0..<24).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        return Base64URL.encode(Data(bytes))
    }()

    /// Records a heartbeat and advances the machine's heartbeat sequence, which lets the server
    /// notice a cloned or restored installation.
    ///
    /// The value the server returns is stored through `identity` before this returns. A status
    /// that is not `isOK` is not an error: the heartbeat was accepted, and what happens to a
    /// suspected clone is the licence policy's decision.
    ///
    /// - Throws: `TamgaError` as `pingHeartbeat(machineId:)` does;
    ///   `TamgaInstallationError.sequenceNotSaved` if the reply could not be stored; or the
    ///   storage backend's error from reading the current value, before any request.
    public func pingHeartbeat(
        machineId: String, identity: InstallationIdentity
    ) async throws -> HeartbeatPing {
        do {
            try await identity.gate.acquire()
        } catch {
            throw TamgaError.transport(
                message: "Cancelled while waiting for an earlier heartbeat.", underlying: error)
        }
        do {
            let ping = try await exchangeSequence(machineId: machineId, identity: identity)
            await identity.gate.release()
            return ping
        } catch {
            await identity.gate.release()
            throw error
        }
    }

    private func exchangeSequence(
        machineId: String, identity: InstallationIdentity
    ) async throws -> HeartbeatPing {
        let previous = try identity.storedSequence(for: machineId)
        let body = JSONValue.object([
            "meta": .object([
                "sequence": previous.map(JSONValue.string) ?? .null,
                "boot": .string(Self.bootNonce)
            ])
        ])
        let data = try await transport.postJSON(
            ["machines", machineId, "actions", "ping-heartbeat"], body: body)
        let envelope = try Self.decode(
            DataMetaEnvelope<MachineAttributes, HeartbeatMetaWire>.self, from: data)
        let machine = Machine.fromResource(envelope.data)
        guard let value = envelope.meta?.sequence, !value.isEmpty else {
            return HeartbeatPing(machine: machine, sequence: nil)
        }
        let sequence = HeartbeatSequence(
            value: value, status: SequenceStatus(rawValue: envelope.meta?.sequenceStatus ?? ""))
        do {
            try identity.save(sequence: value, machineId: machineId)
        } catch {
            throw TamgaInstallationError.sequenceNotSaved(
                machine: machine, sequence: sequence, underlying: error)
        }
        return HeartbeatPing(machine: machine, sequence: sequence)
    }
}
