import Foundation

extension TamgaClient {
    // MARK: - Decoding helpers

    static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do {
            return try TamgaJSONCoding.decoder.decode(type, from: data)
        } catch {
            throw TamgaError.malformedResponse(
                message: "Could not decode the server's response: \(error)", underlying: error)
        }
    }

    static func decodeValidation(_ data: Data) throws -> ValidationResult {
        let envelope = try decode(
            DataMetaEnvelope<LicenseAttributes, ValidationMetaWire>.self, from: data)
        let meta = envelope.meta?.flattened
            ?? ValidationMeta(ts: nil, valid: false, detail: nil, code: .unknown(""))
        return ValidationResult(license: License.fromResource(envelope.data), meta: meta)
    }

    /// The page size a request actually asks for.
    ///
    /// An unset or non-positive `limit` becomes `defaultPageSize` rather than
    /// being omitted, and an over-large one is clamped to it. Both cases used to
    /// truncate silently: omitting `limit` let the server apply its own default
    /// of 25 while `synthesizeCursor` compared the returned count against a
    /// different number, so a genuinely full page read as a short one and
    /// pagination stopped after the first 25 rows.
    static func effectiveLimit(_ options: ListOptions) -> Int {
        options.limit > 0 ? min(options.limit, defaultPageSize) : defaultPageSize
    }

    static func pageQuery(_ options: ListOptions) -> [URLQueryItem] {
        var query = [URLQueryItem(name: "limit", value: String(effectiveLimit(options)))]
        if let after = options.after {
            query.append(URLQueryItem(name: "page[after]", value: after))
        }
        return query
    }

    /// Derives the next cursor for a page.
    ///
    /// These endpoints return no cursor metadata or links, so the cursor is
    /// synthesized: the last item's id, and only when the page came back full
    /// against the page size actually requested. A short or empty page means
    /// there is nothing further to fetch.
    ///
    /// Only valid where keyset pagination really works -- components, not
    /// entitlements. See `listEntitlements`.
    static func synthesizeCursor<A>(_ resources: [JSONAPIResource<A>],
                                    options: ListOptions) -> String? {
        guard resources.count >= effectiveLimit(options) else { return nil }
        return resources.last?.id
    }
}
