import Foundation

/// Where `OfflineFileStateBackend` keeps its record when the application does not say.
///
/// - macOS: `~/Library/Application Support/tamga/<account>/<product>`
/// - Linux: `$XDG_DATA_HOME/tamga/<account>/<product>` (when absolute), else
///   `~/.local/share/tamga/<account>/<product>`
/// - iOS, tvOS, watchOS and visionOS have no such place a library may pick for an app: the
///   application passes a directory of its own (its Application Support directory).
public enum OfflineStateDirectory {
    /// The default directory for this account and product, or
    /// `TamgaOfflineError.invalidConfiguration` where there is none.
    public static func `default`(accountId: String, productId: String) throws -> String {
        #if os(macOS)
        let host = Host.macOS
        #elseif os(Linux)
        let host = Host.linux
        #else
        let host = Host.other
        #endif
        return try resolve(
            host: host, environment: ProcessInfo.processInfo.environment,
            home: NSHomeDirectory(), accountId: accountId, productId: productId)
    }

    enum Host {
        case macOS, linux, other
    }

    /// The pure part, so every host's rule can be tested on any host.
    static func resolve(
        host: Host, environment: [String: String], home: String, accountId: String, productId: String
    ) throws -> String {
        guard OfflineText.isCanonicalUUID(accountId), OfflineText.isCanonicalUUID(productId) else {
            throw TamgaOfflineError.invalidConfiguration("the account and product ids must be canonical UUIDs")
        }
        let tail = "tamga/\(accountId)/\(productId)"
        switch host {
        case .other:
            throw TamgaOfflineError.invalidConfiguration(
                "this platform has no default offline state directory: pass one")
        case .linux:
            if let xdg = environment["XDG_DATA_HOME"], xdg.hasPrefix("/") {
                return xdg.trimmingTrailingSlashes() + "/" + tail
            }
            return try homePath(home) + "/.local/share/" + tail
        case .macOS:
            return try homePath(home) + "/Library/Application Support/" + tail
        }
    }

    private static func homePath(_ home: String) throws -> String {
        guard home.hasPrefix("/"), home != "/" else {
            throw TamgaOfflineError.invalidConfiguration("there is no home directory: pass a state directory")
        }
        return home.trimmingTrailingSlashes()
    }
}

extension String {
    fileprivate func trimmingTrailingSlashes() -> String {
        var result = self
        while result.count > 1, result.hasSuffix("/") { result.removeLast() }
        return result
    }
}
