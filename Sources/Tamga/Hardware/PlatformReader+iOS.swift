#if os(iOS)
import Dispatch
import Foundation
import UIKit

/// iOS exposes no hardware identifier to an app. The only source is
/// `identifierForVendor`, an OS-install id (`os-machine-id`), which the
/// detector refuses unless the caller opts in.
struct PlatformReader: HardwareSourceReading {
    func read(_ source: FingerprintSource) -> HardwareRead {
        guard source == .osMachineID else { return .failure(.notOnThisPlatform) }
        guard let vendorID = Self.identifierForVendor() else {
            // Nil until the first unlock after a reboot, and after the vendor's
            // last app is removed.
            return .failure(.missing)
        }
        return HardwareFallback.machineID(Array(vendorID.uuidString.utf8))
    }

    /// `UIDevice` is main-actor isolated. `detect()` is meant to run off the main actor, so hop to the
    /// main queue and block this thread until it answers; if already on the main thread, read directly
    /// (a `sync` hop from the main queue would deadlock). The remaining hazard is documented on
    /// `HardwareFingerprintDetector`: a main thread that waits for the caller of `detect()` deadlocks it.
    private static func identifierForVendor() -> UUID? {
        if Thread.isMainThread {
            return MainActor.assumeIsolated { UIDevice.current.identifierForVendor }
        }
        return DispatchQueue.main.sync {
            MainActor.assumeIsolated { UIDevice.current.identifierForVendor }
        }
    }
}
#endif
