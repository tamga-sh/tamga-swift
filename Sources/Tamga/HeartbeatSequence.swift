import Foundation

/// What the server made of the sequence value a heartbeat presented.
///
/// An open set: a status this release does not know keeps its wire string.
public struct SequenceStatus: RawRepresentable, Equatable, Hashable, Sendable {
    public let rawValue: String

    public init(rawValue: String) {
        self.rawValue = rawValue
    }

    /// The first sequence issued for this machine.
    public static let enrolled = SequenceStatus(rawValue: "ENROLLED")
    /// The value presented was the current one.
    public static let ok = SequenceStatus(rawValue: "OK")
    /// The previous value was presented again. From one process this is a retry.
    public static let duplicate = SequenceStatus(rawValue: "DUPLICATE")
    /// An older value was presented: a copy or a restored backup may be running.
    public static let regressed = SequenceStatus(rawValue: "REGRESSED")
    /// A value the server never issued.
    public static let unknown = SequenceStatus(rawValue: "UNKNOWN")
    /// No value was presented although the machine has one.
    public static let reset = SequenceStatus(rawValue: "RESET")
}

/// The server's suspicion that one machine runs in several places
/// (`Machine.cloneStatus`). An open set, like `SequenceStatus`.
public struct CloneStatus: RawRepresentable, Equatable, Hashable, Sendable {
    public let rawValue: String

    public init(rawValue: String) {
        self.rawValue = rawValue
    }

    /// Wire value `NONE`. Not named `none`, which would read as `Optional.none`.
    public static let clear = CloneStatus(rawValue: "NONE")
    public static let suspected = CloneStatus(rawValue: "SUSPECTED")
    public static let confirmed = CloneStatus(rawValue: "CONFIRMED")
}

/// The sequence part of a heartbeat reply.
public struct HeartbeatSequence: Equatable, Sendable {
    /// The value to present on the next heartbeat. Already stored.
    public let value: String
    public let status: SequenceStatus

    /// `true` for `.ok` and `.enrolled`. Anything else is worth logging.
    public var isOK: Bool { status == .ok || status == .enrolled }
}

/// The reply to a heartbeat made with an installation identity.
public struct HeartbeatPing: Equatable, Sendable {
    public let machine: Machine
    /// `nil` when the server does not speak heartbeat sequences.
    public let sequence: HeartbeatSequence?
}

/// A failure of the installation identity's storage.
public enum TamgaInstallationError: Error, Sendable {
    /// The store holds something that is not an installation record. It is not overwritten.
    case unreadableState
    /// The heartbeat reached the server but the new sequence could not be stored. The next one
    /// will present the old value, which the server may report as a duplicate or regression.
    case sequenceNotSaved(machine: Machine, sequence: HeartbeatSequence, underlying: any Error)
}

/// `meta` of a sequenced heartbeat reply.
struct HeartbeatMetaWire: Decodable {
    let sequence: String?
    let sequenceStatus: String?
}
