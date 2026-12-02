import Foundation

/// One candidate of an ordered fallback within a single source.
enum HardwareCandidate: Sendable {
    /// The key or file does not exist.
    case absent
    /// It exists; this is what reading and normalising it gave.
    case present(HardwareRead)
}

/// The normalise-then-gate pipeline and the ordered fallback of contract section 3.3.
enum HardwareFallback {
    /// The first existing, usable candidate wins. If none is usable, the reason
    /// is the first existing candidate's, or `missing` if none exists.
    static func resolve(_ candidates: [HardwareCandidate]) -> HardwareRead {
        var firstFailure: HardwareUnavailableReason?
        for candidate in candidates {
            guard case .present(let read) = candidate else { continue }
            switch read {
            case .success: return read
            case .failure(let reason): firstFailure = firstFailure ?? reason
            }
        }
        return .failure(firstFailure ?? .missing)
    }

    /// A normalised value that is a placeholder is unusable; a `nil` is `missing`.
    static func gate(_ value: String?) -> HardwareRead {
        guard let value else { return .failure(.missing) }
        return HardwarePlaceholder.isPlaceholder(value) ? .failure(.placeholder) : .success(value)
    }

    static func serial(_ bytes: [UInt8]) -> HardwareRead { gate(HardwareNormalise.serial(bytes)) }
    static func machineID(_ bytes: [UInt8]) -> HardwareRead { gate(HardwareNormalise.machineID(bytes)) }
    static func uuidText(_ bytes: [UInt8]) -> HardwareRead { gate(HardwareNormalise.uuidText(bytes)) }
}
