import Foundation
import Tamga

extension TestSigningKey {
    /// A key set for the verifier's `signingKeys:` parameter, built from test
    /// keys, for **tests only**: `current` live and every key of `retired` marked
    /// retired (verification only), as after a key rotation.
    ///
    /// Files and proofs verify under any key in the set; a signed validation
    /// reply verifies only under a live one. Use it to test that your app keeps
    /// accepting files issued before a rotation.
    public static func keySet(current: TestSigningKey, retired: [TestSigningKey] = []) -> [TamgaSigningKey] {
        [current.signingKey]
            + retired.map { $0.signingKey(status: TamgaSigningKey.retiredStatus) }
    }
}
