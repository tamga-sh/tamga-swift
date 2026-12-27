import Foundation

/// Pings a process's heartbeat on a timer.
///
/// The process window is a **hardcoded 30 seconds** -- far shorter than even
/// a machine's 600s fallback -- and has no resurrection grace period at all:
/// once a process misses its window the row is deleted outright rather than
/// being marked dead and revivable.
///
/// That makes the tick callback more important here than for machines. A failed
/// ping is much closer to losing the process registration entirely, and the
/// correct recovery is usually to re-create the process rather than keep
/// pinging a row that no longer exists.
public actor ProcessHeartbeatScheduler {
    /// The server's hardcoded process heartbeat window.
    public static let window: TimeInterval = 30

    /// A third of `window`, leaving room for two consecutive failures.
    public static let defaultInterval: TimeInterval = window / 3

    private let client: TamgaClient
    private let processId: String
    private let interval: TimeInterval
    private let onTick: @Sendable (MachineProcess?, (any Error)?) async -> Void
    private var task: Task<Void, Never>?

    /// Creates a scheduler. It does not start until `start()` is called.
    ///
    /// **`interval` takes the same one-second floor** as `HeartbeatScheduler`,
    /// for the same reason: this is the identical unguarded `Task.sleep` one
    /// type away, so an explicit `0` -- or a `.nan` out of caller-side
    /// arithmetic -- spins `POST /processes/{id}/actions/ping` exactly as hard.
    /// The 30s window is hardcoded server-side, so the floor is still thirty
    /// pings inside it and costs nothing here.
    public init(
        client: TamgaClient,
        processId: String,
        interval: TimeInterval = ProcessHeartbeatScheduler.defaultInterval,
        onTick: @escaping @Sendable (MachineProcess?, (any Error)?) async -> Void = { _, _ in }
    ) {
        self.client = client
        self.processId = processId
        self.interval = HeartbeatScheduler.flooredInterval(interval)
        self.onTick = onTick
    }

    /// Whether the scheduler is currently running.
    public var isRunning: Bool { task != nil }

    /// The interval this scheduler settled on. Internal: exposed so a test can
    /// assert the floor bound rather than infer it from timing.
    var configuredInterval: TimeInterval { interval }

    /// Starts pinging, with the first ping one interval from now.
    public func start() {
        guard task == nil else { return }
        let interval = self.interval
        task = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))
                } catch {
                    return
                }
                guard let self else { return }
                await self.tick()
            }
        }
    }

    /// Stops pinging. Safe to call more than once.
    ///
    /// A ping already in flight is allowed to finish, so one final tick
    /// callback may arrive after this returns. Nothing further is scheduled.
    public func stop() {
        task?.cancel()
        task = nil
    }

    /// Stops pinging and deletes the process registration.
    ///
    /// **This is the shutdown path, and skipping it leaks a row permanently.**
    /// The server's process reaper does not run, so a registration nothing
    /// deletes survives its own process, its own machine's next boot, and every
    /// boot after that. Processes count against `policy.maxProcesses`, so the
    /// accumulation eventually fails a validation with `TOO_MANY_PROCESSES`
    /// long after the application that caused it stopped running.
    ///
    /// Pinging stops first, so a tick cannot race the delete and re-create
    /// nothing -- a ping against a deleted row is a `404`, not a resurrection.
    ///
    /// - Throws: whatever `deleteProcess` throws. A `404`
    ///   (`TamgaError.isNotFound`) means the row was already gone, which on a
    ///   shutdown path is usually not worth surfacing.
    public func stopAndDelete() async throws {
        stop()
        try await client.deleteProcess(processId)
    }

    /// Sends one ping and reports the outcome.
    func tick() async {
        do {
            let process = try await client.pingProcess(processId: processId)
            await onTick(process, nil)
        } catch {
            await onTick(nil, error)
        }
    }
}
