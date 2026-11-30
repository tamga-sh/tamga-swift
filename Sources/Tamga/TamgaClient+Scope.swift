import Foundation

extension TamgaClient {
    // MARK: - Product pin and scope assertion

    /// The scope a validation is really made under: the caller's, with the
    /// client's `productId` filling `product` when the caller left it unset. An
    /// explicit scope wins on conflict.
    func effectiveScope(_ scope: Scope?) -> Scope? {
        guard let productId else { return scope }
        var merged = scope ?? Scope()
        if merged.product == nil { merged.product = productId }
        return merged
    }

    /// Flips a verdict whose own licence contradicts the scope that was asked
    /// for. **Fail-closed:** under `scope.product` (`scope.policy`) a reply whose
    /// `product_id` (`policy_id`) is *absent* is as wrong as one that differs --
    /// an old server that drops the scope, or a stripped reply, is exactly the
    /// case this exists for. Applies to 2xx replies only: an error reply raises
    /// its usual typed error before it gets here.
    static func assertScope(_ result: ValidationResult, _ scope: Scope?) -> ValidationResult {
        guard let scope else { return result }
        func differs(_ expected: String?, _ actual: String?) -> Bool {
            guard let expected else { return false }
            guard let actual else { return true }
            return expected.lowercased() != actual.lowercased()
        }
        let mismatch: (ValidationCode, String)?
        if differs(scope.product, result.license.productId) {
            mismatch = (.productScopeMismatch, "the license belongs to a different product than the scope")
        } else if differs(scope.policy, result.license.policyId) {
            mismatch = (.policyScopeMismatch, "the license belongs to a different policy than the scope")
        } else {
            mismatch = nil
        }
        guard let (code, detail) = mismatch else { return result }
        return ValidationResult(
            license: result.license,
            meta: ValidationMeta(ts: result.meta.ts, valid: false, detail: detail, code: code))
    }
}
