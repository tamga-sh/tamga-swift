import Foundation

/// Request options for `listReleases`. Offset-paginated: ask for a page by number and read
/// `OffsetPage.pageInfo` to find out whether another exists.
///
/// Multi-value filters are comma-joined into one value per key, as in `ListMachinesOptions`.
public struct ListReleasesOptions: Equatable, Sendable {
    /// The 1-based page to fetch. Values below 1 are not sent.
    public var pageNumber: Int
    /// How many releases per page. A non-positive value requests the server's maximum,
    /// `TamgaClient.defaultPageSize`.
    public var pageSize: Int
    /// Restrict to these products (`filter[product]`). Naming a product the caller may not
    /// see is an error (`404` or `403`), not an empty page.
    public var productIds: [String]
    /// Restrict to these channels (`filter[channel]`).
    public var channels: [String]
    /// Restrict to these statuses (`filter[status]`), such as `"PUBLISHED"`. It can only
    /// narrow what the caller may see.
    public var statuses: [String]
    /// Free-text search (`filter[q]`).
    public var query: String?
    /// `created_at`, `updated_at`, `version` or `name`. `version` sorts as text, not by
    /// semver precedence.
    public var sort: String?
    /// Sort descending rather than ascending. Sent only with `sort`.
    public var descending: Bool

    /// Creates list options.
    public init(
        pageNumber: Int = 0,
        pageSize: Int = 0,
        productIds: [String] = [],
        channels: [String] = [],
        statuses: [String] = [],
        query: String? = nil,
        sort: String? = nil,
        descending: Bool = false
    ) {
        self.pageNumber = pageNumber
        self.pageSize = pageSize
        self.productIds = productIds
        self.channels = channels
        self.statuses = statuses
        self.query = query
        self.sort = sort
        self.descending = descending
    }

    var queryItems: [URLQueryItem] {
        var items = [
            URLQueryItem(name: "page[size]",
                         value: String(TamgaClient.effectiveLimit(ListOptions(limit: pageSize))))
        ]
        if pageNumber > 0 {
            items.append(URLQueryItem(name: "page[number]", value: String(pageNumber)))
        }
        let filters = [("filter[product]", productIds), ("filter[channel]", channels),
                       ("filter[status]", statuses)]
        for (name, values) in filters where !values.isEmpty {
            items.append(URLQueryItem(name: name, value: values.joined(separator: ",")))
        }
        if let query, !query.isEmpty {
            items.append(URLQueryItem(name: "filter[q]", value: query))
        }
        if let sort, !sort.isEmpty {
            items.append(URLQueryItem(name: "sort", value: sort))
            items.append(URLQueryItem(name: "order", value: descending ? "desc" : "asc"))
        }
        return items
    }
}
