import Crypto
import Foundation

/// What an offline request asks the server for.
public enum OfflineRequestKind: String, Sendable, Equatable, CaseIterable, Codable {
    /// A bundle that activates this machine: a new seat, or the same machine adopted again.
    case activate
    /// A fresh bundle for the machine that holds one.
    case renew
    /// Hands this machine's seat back. Build it with
    /// `OfflineActivator.createDeactivationReceipt()`, never `createRequest`.
    case deactivate
}

/// The optional description of this machine the console shows next to the seat.
///
/// Every member is optional and an absent one is left out of the request (never sent as
/// `null`). `memory` and `disk` are in **megabytes**, like the online API's machine fields.
/// Text members are 1 to 255 bytes with no control, format or separator character and not
/// whitespace only; numbers are non-negative (`cores` fits an `Int32`).
public struct OfflineMachineInfo: Sendable, Equatable {
    public var name: String?
    public var hostname: String?
    public var platform: String?
    public var cores: Int?
    public var memory: Int64?
    public var disk: Int64?

    public init(
        name: String? = nil,
        hostname: String? = nil,
        platform: String? = nil,
        cores: Int? = nil,
        memory: Int64? = nil,
        disk: Int64? = nil
    ) {
        self.name = name
        self.hostname = hostname
        self.platform = platform
        self.cores = cores
        self.memory = memory
        self.disk = disk
    }
}

/// A built `tor1` request, ready to be shown or saved.
public struct OfflineRequest: Sendable, Equatable {
    /// What the request asks for.
    public let kind: OfflineRequestKind
    /// The request text: `"tor1."` plus base64url of the payload, at most 1536 bytes. Its
    /// SHA-256 is the request digest the bundle echoes.
    public let text: String
    /// `tamga-<kind>-<first 8 hex of SHA-256(fingerprint)>.req`.
    public let fileName: String
    /// The offline activation page with the request in the URL **fragment** (which browsers
    /// never send to a server), or `nil` unless the configuration has a `pageBaseURL`. Render
    /// it as a QR code in the application; this library does not.
    public let url: String?

    /// The content of the `.req` file: the text plus one newline.
    public var fileBytes: Data { Data((text + "\n").utf8) }

    /// The lower-case hex SHA-256 of `text`, as the bundle's `request_digest`.
    public var digest: String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    init(kind: OfflineRequestKind, text: String, fileName: String, url: String?) {
        self.kind = kind
        self.text = text
        self.fileName = fileName
        self.url = url
    }

    /// Rebuilds the request of a stored `text`, so one created before a restart can be shown
    /// again byte for byte.
    static func make(
        kind: OfflineRequestKind, text: String, fingerprint: String, accountId: String, pageBaseURL: String?
    ) -> OfflineRequest {
        let fingerprintHash = SHA256.hash(data: Data(fingerprint.utf8)).prefix(4)
            .map { String(format: "%02x", $0) }.joined()
        return OfflineRequest(
            kind: kind, text: text,
            fileName: "tamga-\(kind.rawValue)-\(fingerprintHash).req",
            url: pageBaseURL.map { "\($0)/\(accountId)/activate#r=\(text)" })
    }
}
