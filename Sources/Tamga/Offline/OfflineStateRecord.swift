import Crypto
import Foundation

/// The plaintext of the sealed state record. Its layout is private to this SDK: no other SDK
/// reads it, and nothing outside this file may depend on it.
struct OfflineStateRecord: Codable, Equatable {
    static let version = 1
    static let maxTombstones = 16
    static let maxReceipts = 16
    /// How long a request waits for its bundle: the server's own freshness window.
    static let pendingMaxAgeSeconds: Int64 = 30 * 24 * 3600
    /// How far ahead of the trusted time a request's `created` may lie before it is dead: a
    /// request made while the clock ran ahead must not block every later import.
    static let pendingFutureSkewSeconds: Int64 = 300
    /// A receipt shown again after this long is re-minted: the server refuses requests older
    /// than 30 days.
    static let receiptMaxAgeSeconds: Int64 = 7 * 24 * 3600

    /// The activation or renewal request waiting for its answer, kept whole so it can be shown
    /// again after a restart.
    struct Pending: Codable, Equatable {
        var kind: OfflineRequestKind
        var nonce: String
        var digest: String
        var text: String
        var created: Int64
    }

    /// A deactivation request that still has to reach the server, keyed by the `jti` of the
    /// bundle it released. One per deactivation: replacing an undelivered one would strand its
    /// seat.
    struct Receipt: Codable, Equatable {
        var jti: String
        var text: String
        var licenseId: String
        var machineId: String
        var created: Int64

    }

    /// The bundle in force, kept as the signed text so every start re-verifies it rather than
    /// trusting a stored verdict.
    struct Installed: Codable, Equatable {
        var bundle: String
        var jti: String
        var licenseId: String
        var machineId: String
        var iat: Int64
        var exp: Int64?

    }

    var version: Int = OfflineStateRecord.version
    var pending: Pending?
    var receipts: [Receipt] = []
    var installed: Installed?
    var tombstones: [String] = []
    var highWater: Int64 = 0
    var writes: UInt64 = 0

    /// Written with the snake-case key strategy (`highWater` is `high_water`).
    enum CodingKeys: String, CodingKey {
        case version = "v"
        case pending, receipts, installed, tombstones, writes, highWater
    }

    /// The pending request unless it has waited longer than the server accepts one for.
    func livePending(now: Int64) -> Pending? {
        guard let pending, now - pending.created <= Self.pendingMaxAgeSeconds,
              pending.created - now <= Self.pendingFutureSkewSeconds else { return nil }
        return pending
    }

    func hasTombstone(_ jti: String) -> Bool {
        tombstones.contains { ConstantTime.equals($0, jti) }
    }

    /// Records a revoked `jti`, keeping the last sixteen.
    mutating func addTombstone(_ jti: String) {
        tombstones.append(jti)
        if tombstones.count > Self.maxTombstones {
            tombstones.removeFirst(tombstones.count - Self.maxTombstones)
        }
    }
}

/// Seals and opens the record with AES-256-GCM under a key derived from the licence key, the
/// account, the product and the fingerprint: useless without the licence key, and it cannot be
/// edited or moved to another account, product or machine. The sealing stops third parties and
/// casual edits; it does not stop the licence holder, who has every input (see the README).
struct OfflineStateSealer {
    static let aad = Data("tamga-offline-state/v1".utf8)

    private static var decoder: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return decoder
    }

    let licenseKey: String
    let accountId: String
    let productId: String
    let fingerprint: String

    private var key: Data {
        Hkdf.deriveOfflineStateKey(
            licenseKey: licenseKey, accountId: accountId, productId: productId, fingerprint: fingerprint)
    }

    /// `nonce (12) ‖ ciphertext ‖ tag (16)` with a fresh random nonce.
    func seal(_ record: OfflineStateRecord) throws -> Data {
        let plaintext: Data
        do {
            let encoder = JSONEncoder()
            encoder.keyEncodingStrategy = .convertToSnakeCase
            plaintext = try encoder.encode(record)
        } catch {
            throw TamgaOfflineError.stateBackend("could not encode the offline state")
        }
        let nonce = Data(AES.GCM.Nonce())
        do {
            let sealed = try AesGcmCipher.seal(key: key, nonce: nonce, plaintext: plaintext, authenticating: Self.aad)
            return nonce + sealed.ciphertext + sealed.tag
        } catch {
            throw TamgaOfflineError.stateBackend("could not seal the offline state")
        }
    }

    /// Every failure is `stateTampered`: to the caller a damaged file and a forged one are the
    /// same thing.
    func open(_ blob: Data) throws -> OfflineStateRecord {
        let nonceLength = AesGcmCipher.nonceLength
        guard blob.count >= nonceLength + AesGcmCipher.tagLength else { throw TamgaOfflineError.stateTampered }
        let bytes = Data(blob)
        let nonce = bytes.prefix(nonceLength)
        let tag = bytes.suffix(AesGcmCipher.tagLength)
        let ciphertext = bytes.dropFirst(nonceLength).dropLast(AesGcmCipher.tagLength)
        guard let plaintext = try? AesGcmCipher.open(
            key: key, nonce: Data(nonce), ciphertext: Data(ciphertext), tag: Data(tag), authenticating: Self.aad),
              let record = try? Self.decoder.decode(OfflineStateRecord.self, from: plaintext),
              record.version == OfflineStateRecord.version,
              record.receipts.count <= OfflineStateRecord.maxReceipts,
              record.tombstones.count <= OfflineStateRecord.maxTombstones,
              record.pending.map({ $0.kind != .deactivate }) ?? true
        else {
            throw TamgaOfflineError.stateTampered
        }
        return record
    }
}
