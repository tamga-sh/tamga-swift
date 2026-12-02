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

    /// A property read from the OS registry (an IOKit/CoreFoundation value, held
    /// as `Any?` so this runs and is tested on every OS). Only a string is a
    /// value. A string that holds a NUL, a lone surrogate (which Swift turns
    /// into U+FFFD) or any other byte outside `0x20`-`0x7E` is `missing`: it is
    /// never truncated at the NUL and never carried in a failure.
    static func registryProperty(_ property: Any?, normalise: ([UInt8]) -> HardwareRead) -> HardwareRead {
        guard let text = property as? String else { return .failure(.missing) }
        return normalise(Array(text.utf8))
    }

    static func serial(_ bytes: [UInt8]) -> HardwareRead { gate(HardwareNormalise.serial(bytes)) }
    static func machineID(_ bytes: [UInt8]) -> HardwareRead { gate(HardwareNormalise.machineID(bytes)) }
    static func uuidText(_ bytes: [UInt8]) -> HardwareRead { gate(HardwareNormalise.uuidText(bytes)) }
}
