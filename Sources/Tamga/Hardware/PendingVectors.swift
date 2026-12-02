// PENDING-VECTORS: this whole file is a placeholder. The normaliser, the
// placeholder list and the udev text parser are driven by the shared vectors
// (`vectors/FROZEN`) and must not be written from a reading of the contract.
// It is replaced, not edited, once the vectors are frozen.
import Foundation

enum HardwareValueKind: Sendable {
    case uuid, serial, mac, machineID
}

enum HardwareNormalise {
    static func accept(_ raw: String, as kind: HardwareValueKind) -> HardwareRead {
        .failure(.missing)
    }
}

enum UdevText {
    static func serial(in text: String) -> String? { nil }
}
