import Foundation
import Tamga

/// The FIPS 204 context string of each signed Tamga format, for **tests only**.
///
/// One account key signs every format, and each signature is bound to its
/// format: a machine-file signature never verifies as a licence file, a proof or
/// a validation reply, even over identical bytes. The builders on
/// `TestSigningKey` pick the right one; this type is for tests that call
/// `TestSigningKey.sign(_:context:)` themselves, usually to build a file signed
/// under the wrong context and prove the verifier refuses it.
public enum TestSigningContext: Sendable, CaseIterable {
    /// `tamga/license-file/v1`: a `.lic` file.
    case licenseFile
    /// `tamga/machine-file/v1`: a `.machine` file.
    case machineFile
    /// `tamga/offline-proof/v3`: a `v3.` offline proof.
    case offlineProof
    /// `tamga/validation-response/v1`: a signed validation reply.
    case validationResponse
    /// `tamga/offline-bundle/v1`: a `.tamga` offline activation bundle.
    case offlineBundle

    /// The ASCII context string, passed to ML-DSA as its raw bytes.
    public var string: String { context.string }

    /// `string` as bytes.
    public var bytes: Data { context.bytes }

    /// The verifier's own context, so the strings cannot drift from the ones the
    /// SDK verifies with. The switch is exhaustive on purpose.
    var context: MlDsa87.Context {
        switch self {
        case .licenseFile: return .licenseFile
        case .machineFile: return .machineFile
        case .offlineProof: return .offlineProof
        case .validationResponse: return .validationResponse
        case .offlineBundle: return .offlineBundle
        }
    }
}
