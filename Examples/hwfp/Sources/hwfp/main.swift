import Foundation
import Tamga

// Usage: hwfp <account-uuid> [--allow-os-install-ids] [--source <label>]...
//
// Prints exactly "<fingerprint hex> <source label>" on stdout. When no source
// is usable it prints the per-source reasons on stderr and exits 1.

func fail(_ message: String, code: Int32) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(code)
}

var arguments = Array(CommandLine.arguments.dropFirst())
guard !arguments.isEmpty else {
    fail("usage: hwfp <account-uuid> [--allow-os-install-ids] [--source <label>]...", code: 2)
}

let namespace = arguments.removeFirst()
var pinned: [FingerprintSource] = []
var allowOsInstallIds = false
while !arguments.isEmpty {
    switch arguments.removeFirst() {
    case "--allow-os-install-ids":
        allowOsInstallIds = true
    case "--source":
        guard !arguments.isEmpty, let source = FingerprintSource(rawValue: arguments.removeFirst()) else {
            fail("--source needs a known source label", code: 2)
        }
        pinned.append(source)
    default:
        fail("unknown argument", code: 2)
    }
}

var detector = HardwareFingerprintDetector(namespace: namespace).allowOsInstallIds(allowOsInstallIds)
if !pinned.isEmpty { detector = detector.sources(pinned) }

do {
    let fingerprint = try detector.detect()
    print("\(fingerprint.value) \(fingerprint.source.label)")
} catch {
    fail("\(error)", code: 1)
}
