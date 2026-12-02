#if os(macOS)
import Foundation
import IOKit

/// macOS: IOKit's `IOPlatformExpertDevice`. No root, no subprocess.
///
/// This file and its iOS/Linux siblings are the only places that touch
/// platform APIs.
struct PlatformReader: HardwareSourceReading {
    func read(_ source: FingerprintSource) -> HardwareRead {
        switch source {
        case .platformUUID: return Self.expertDeviceProperty("IOPlatformUUID", normalise: HardwareFallback.uuidText)
        case .smbiosSerial:
            return Self.expertDeviceProperty("IOPlatformSerialNumber", normalise: HardwareFallback.serial)
        case .smbiosSystemUUID, .bootDiskSerial, .permanentMAC, .osMachineID:
            return .failure(.notOnThisPlatform)
        }
    }

    private static func expertDeviceProperty(
        _ key: String, normalise: ([UInt8]) -> HardwareRead
    ) -> HardwareRead {
        // SAFETY: IOServiceMatching returns a +1 CFMutableDictionary that
        // IOServiceGetMatchingService consumes (it releases the dictionary
        // whether or not it finds a service), so the dictionary is not released
        // here. A returned service port is released exactly once below via the
        // defer, on every path including the early returns.
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard service != IO_OBJECT_NULL else {
            return .failure(.ioError(code: Int32(bitPattern: UInt32(kIOReturnNotFound))))
        }
        defer { IOObjectRelease(service) }

        // SAFETY: IORegistryEntryCreateCFProperty follows the Create rule: the
        // returned reference is +1, so `takeRetainedValue()` hands ownership to
        // ARC and the CF object is released when `property` goes out of scope.
        // `service` is valid until the deferred release above.
        guard let property = IORegistryEntryCreateCFProperty(
            service, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() else {
            return .failure(.missing)
        }
        // The property is a CFString for both keys; any other CF type means
        // this machine has no usable value.
        guard let text = property as? String else { return .failure(.missing) }
        return normalise(Array(text.utf8))
    }
}
#endif
