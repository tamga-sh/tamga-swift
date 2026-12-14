import Foundation

/// A machine fingerprint together with where it came from, as the request states it.
public struct OfflineFingerprint: Sendable, Equatable {
    let value: String
    let scheme: String
    let source: String?

    /// A fingerprint from the hardware detector: the scheme `tamga-hw-v1` and the source it
    /// was read from, exactly what online activation would put into `metadata.fingerprint`.
    public init(_ hardware: HardwareFingerprint) {
        self.init(value: hardware.value, scheme: HardwareFingerprint.scheme, source: hardware.source.label)
    }

    /// A fingerprint the application computed itself: the scheme is `custom` and no source is
    /// stated. The same value must be used for every call of this device, or the bundle it
    /// was issued for stops matching.
    public init(custom value: String) {
        self.init(value: value, scheme: "custom", source: nil)
    }

    init(value: String, scheme: String, source: String?) {
        self.value = value
        self.scheme = scheme
        self.source = source
    }
}

// The value identifies the device and keys the sealed state: no textual form carries it.
extension OfflineFingerprint: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "OfflineFingerprint(scheme: \(scheme), <redacted>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [], displayStyle: .struct) }
}

/// How an `OfflineActivator` is set up. All of it is about the build and the device, none of it
/// about a request.
///
/// The licence key never appears in `description`, `debugDescription` or a mirror of this value.
public struct OfflineConfig: Sendable {
    /// The shortest and longest `rollbackTolerance`, in seconds, and the default.
    public static let rollbackToleranceRange: ClosedRange<Int64> = 60...3600
    public static let defaultRollbackTolerance: Int64 = 300

    /// The account and product this application belongs to, as lower-case canonical UUIDs.
    public var accountId: String
    public var productId: String
    /// The customer's licence key. It opens the encrypted files of a bundle and seals the local
    /// state; it is never written anywhere.
    public var licenseKey: String
    /// The licence's id, when the application knows it: a bundle for another licence is then
    /// refused.
    public var licenseId: String?
    /// This machine's fingerprint and where it came from.
    public var fingerprint: OfflineFingerprint
    /// The account's signing keys, **compiled into the build**. Never fill this from a key set
    /// fetched at run time: an attacker who can answer that request can sign bundles.
    public var trustedKeys: [TamgaSigningKey]
    /// Where the sealed state lives. `OfflineFileStateBackend` on a desktop; on iOS pass a
    /// directory of the application, or a backend of your own (a keychain one, say).
    public var state: any OfflineStateBackend
    /// The console origin (`https://console.example.com`). When set, every request also carries
    /// the URL of the offline activation page.
    public var pageBaseURL: String?
    /// How far the system clock may fall behind the highest time already seen before verifying
    /// fails with `TamgaOfflineError.clockRollback`, in seconds: 60 to 3600, default 300.
    public var rollbackTolerance: Int64
    /// The system time in Unix seconds. `nil` reads the system clock. This is the activator's
    /// only clock and it also drives the expiry checks of the files.
    public var clock: (@Sendable () -> Int64)?
    /// What the licence and machine files are held to besides the signature. The activator
    /// forces `requireEncrypted`; `expectedProductId` must be unset or equal to `productId`;
    /// `now` must be unset (the trusted time is used).
    public var licenseOptions: LicenseVerifyOptions

    public init(
        accountId: String,
        productId: String,
        licenseKey: String,
        licenseId: String? = nil,
        fingerprint: OfflineFingerprint,
        trustedKeys: [TamgaSigningKey],
        state: any OfflineStateBackend,
        pageBaseURL: String? = nil,
        rollbackTolerance: Int64 = OfflineConfig.defaultRollbackTolerance,
        clock: (@Sendable () -> Int64)? = nil,
        licenseOptions: LicenseVerifyOptions = LicenseVerifyOptions()
    ) {
        self.accountId = accountId
        self.productId = productId
        self.licenseKey = licenseKey
        self.licenseId = licenseId
        self.fingerprint = fingerprint
        self.trustedKeys = trustedKeys
        self.state = state
        self.pageBaseURL = pageBaseURL
        self.rollbackTolerance = rollbackTolerance
        self.clock = clock
        self.licenseOptions = licenseOptions
    }
}

extension OfflineConfig: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "OfflineConfig(account: \(accountId), product: \(productId), licenseKey: <redacted>)"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: ["accountId": accountId, "productId": productId, "licenseKey": "<redacted>"])
    }
}

extension OfflineConfig {
    /// Checks every input once so a mistake shows at construction, not at the first request.
    /// Returns the page base URL without trailing slashes.
    func validated() throws -> String? {
        try validateIdentity()
        guard OfflineConfig.rollbackToleranceRange.contains(rollbackTolerance) else {
            throw TamgaOfflineError.invalidConfiguration("rollbackTolerance must be 60 to 3600 seconds")
        }
        guard trustedKeys.contains(where: { $0.isUsableMlDsa87 && $0.isLive }) else {
            throw TamgaOfflineError.invalidConfiguration("trustedKeys must hold at least one live ML-DSA-87 key")
        }
        if let expected = licenseOptions.expectedProductId, expected != productId {
            throw TamgaOfflineError.invalidConfiguration("licenseOptions.expectedProductId names another product")
        }
        guard licenseOptions.now == nil else {
            throw TamgaOfflineError.invalidConfiguration("licenseOptions.now must be unset: the trusted time is used")
        }
        return try pageBaseURL.map(Self.normalizedPageBaseURL)
    }

    private func validateIdentity() throws {
        guard OfflineText.isCanonicalUUID(accountId), OfflineText.isCanonicalUUID(productId) else {
            throw TamgaOfflineError.invalidConfiguration("accountId and productId must be lower-case canonical UUIDs")
        }
        if let licenseId, !OfflineText.isCanonicalUUID(licenseId) {
            throw TamgaOfflineError.invalidConfiguration("licenseId must be a lower-case canonical UUID")
        }
        guard !licenseKey.isEmpty else {
            throw TamgaOfflineError.invalidConfiguration("licenseKey is required")
        }
    }

    private static func normalizedPageBaseURL(_ raw: String) throws -> String {
        guard let url = URL(string: raw), let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http",
              url.host?.isEmpty == false, url.user == nil, url.password == nil,
              !raw.contains("?"), !raw.contains("#")
        else {
            throw TamgaOfflineError.invalidConfiguration(
                "pageBaseURL must be an http(s) URL without credentials, query or fragment")
        }
        var trimmed = raw
        while trimmed.hasSuffix("/") { trimmed.removeLast() }
        return trimmed
    }
}
