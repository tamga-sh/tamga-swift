import Foundation

/// Where a hardware fingerprint's value was read from.
///
/// Exactly one source feeds a fingerprint, never a combination, so a harmless
/// hardware change (a second disk, a new USB NIC) cannot cost a seat. The raw
/// strings are stable wire strings: a new source gets a new label and an
/// existing label never changes meaning.
public enum FingerprintSource: String, CaseIterable, Hashable, Sendable {
    /// The SMBIOS system UUID. Windows (default) and Linux (pinned only, root only).
    case smbiosSystemUUID = "smbios-system-uuid"
    /// An SMBIOS serial number. macOS `IOPlatformSerialNumber`; Windows and Linux (pinned only).
    case smbiosSerial = "smbios-serial"
    /// The macOS `IOPlatformUUID`.
    case platformUUID = "platform-uuid"
    /// The boot disk's serial number. Linux and Windows.
    case bootDiskSerial = "boot-disk-serial"
    /// A permanent (burned-in) network interface address. Linux and Windows.
    case permanentMAC = "permanent-mac"
    /// An OS-install identifier (`/etc/machine-id`, `MachineGuid`, `identifierForVendor`).
    ///
    /// Copied along with a disk image, so it is refused unless the caller sets
    /// `allowOsInstallIds`.
    case osMachineID = "os-machine-id"

    /// How much a fingerprint from this source resists casual cloning.
    public var strength: FingerprintStrength {
        switch self {
        case .smbiosSystemUUID, .smbiosSerial, .platformUUID, .bootDiskSerial: return .hardware
        case .permanentMAC: return .hardwareWeak
        case .osMachineID: return .osInstall
        }
    }

    /// The label as sent on the wire (the same as `rawValue`).
    public var label: String { rawValue }
}

/// How well a fingerprint's source resists casual cloning. Stable wire strings.
public enum FingerprintStrength: String, CaseIterable, Hashable, Sendable {
    /// Tied to a hardware component an image copy does not carry.
    case hardware
    /// Hardware-derived but easy to change (a network interface).
    case hardwareWeak = "hardware-weak"
    /// An OS-install identifier a disk image carries along.
    case osInstall = "os-install"
}

/// Why one source could not provide a value. Stable wire strings, also used as
/// the per-source reason inside `HardwareFingerprintError.noUsableSource`.
public enum HardwareUnavailableReason: Error, Equatable, Hashable, Sendable {
    /// The source does not exist on this OS.
    case notOnThisPlatform
    /// The OS refused the read (`EACCES`).
    case permissionDenied
    /// The source exists, but this machine has no value for it.
    case missing
    /// The value is a known placeholder such as `To be filled by O.E.M.`.
    case placeholder
    /// Any other OS error. Carries the OS error code and never a value read from the system.
    case ioError(code: Int32)

    /// The wire string for this reason.
    public var wire: String {
        switch self {
        case .notOnThisPlatform: return "not-on-this-platform"
        case .permissionDenied: return "permission-denied"
        case .missing: return "missing"
        case .placeholder: return "placeholder"
        case .ioError: return "io-error"
        }
    }
}

/// Why `HardwareFingerprintDetector.detect()` could not produce a fingerprint.
///
/// No message carries a raw hardware value. `invalidNamespace` is checked
/// first, then `invalidOptions`; both are raised before anything is read.
public enum HardwareFingerprintError: Error, Equatable, Sendable, CustomStringConvertible {
    /// The namespace is not a lowercase hyphenated UUID. A slug is refused on
    /// purpose: one app using the slug and another the UUID would split one
    /// machine into two seats. An uppercase UUID is refused too, never
    /// silently lowercased.
    case invalidNamespace

    /// The pin passed to `sources(_:)` is unusable.
    case invalidOptions(InvalidOptionsReason)

    /// Every source that was tried failed. `attempts` lists each one, in the
    /// order tried, with its reason. When nothing was tried (the platform has
    /// no hardware source, or only an OS-install id that was not allowed) the
    /// list is empty and the error itself carries `.notOnThisPlatform`: see
    /// `reason`.
    case noUsableSource(attempts: [SourceFailure])

    /// What is wrong with a pin.
    public enum InvalidOptionsReason: Equatable, Hashable, Sendable {
        /// `sources([])`.
        case emptyPin
        /// A source listed twice.
        case duplicateSource(FingerprintSource)
        /// `os-machine-id` without `allowOsInstallIds`: a pin cannot bypass the opt-in.
        case osInstallIdNotAllowed
    }

    /// One source that was tried and why it failed.
    public struct SourceFailure: Equatable, Hashable, Sendable {
        /// The source that was tried.
        public let source: FingerprintSource
        /// Why it could not provide a value.
        public let reason: HardwareUnavailableReason

        /// Creates a failure record.
        public init(source: FingerprintSource, reason: HardwareUnavailableReason) {
            self.source = source
            self.reason = reason
        }
    }

    /// The reason carried by the error itself: `.notOnThisPlatform` when
    /// `noUsableSource` has nothing to list, `nil` otherwise.
    public var reason: HardwareUnavailableReason? {
        if case .noUsableSource(let attempts) = self, attempts.isEmpty { return .notOnThisPlatform }
        return nil
    }

    public var description: String {
        switch self {
        case .invalidNamespace:
            return "the fingerprint namespace must be a lowercase hyphenated UUID (the Tamga account UUID)"
        case .invalidOptions(let why):
            return "invalid fingerprint options: " + why.message
        case .noUsableSource(let attempts):
            guard !attempts.isEmpty else {
                return "no usable hardware fingerprint source: not-on-this-platform (no hardware source "
                    + "exists here by default; set allowOsInstallIds to accept an OS-install id, or use "
                    + "TamgaFingerprint.compute with a custom id)"
            }
            let detail = attempts.map { attempt -> String in
                if case .ioError(let code) = attempt.reason {
                    return "\(attempt.source.label): \(attempt.reason.wire) (\(code))"
                }
                return "\(attempt.source.label): \(attempt.reason.wire)"
            }
            return "no usable hardware fingerprint source (" + detail.joined(separator: ", ") + ")"
        }
    }
}

extension HardwareFingerprintError.InvalidOptionsReason {
    fileprivate var message: String {
        switch self {
        case .emptyPin: return "the pinned source list is empty"
        case .duplicateSource(let source): return "source \(source.label) is pinned twice"
        case .osInstallIdNotAllowed:
            return "os-machine-id is pinned but allowOsInstallIds is false; opt in explicitly"
        }
    }
}

extension HardwareFingerprintError: LocalizedError {
    public var errorDescription: String? { description }
}
