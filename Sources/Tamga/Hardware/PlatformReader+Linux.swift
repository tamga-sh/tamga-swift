#if os(Linux)
import Foundation

/// Linux: file reads only. See `LinuxFileReader`, which holds the logic and is
/// testable against fixture trees on any OS.
struct PlatformReader: HardwareSourceReading {
    func read(_ source: FingerprintSource) -> HardwareRead {
        LinuxFileReader().read(source)
    }
}
#endif
