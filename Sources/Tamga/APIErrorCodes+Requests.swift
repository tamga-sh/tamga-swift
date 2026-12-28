/// Request-parsing refusals and the artifact readiness refusal. A code with no constant still
/// arrives on `TamgaError.APIError` with its status, code and detail.
extension TamgaAPIErrorCode {
    /// `409`: a download of an artifact with no finished upload. Only vendor credentials see
    /// it; other callers get `notFound`.
    public static let artifactNotReady = "ARTIFACT_NOT_READY"

    /// `400`: the query string did not parse.
    public static let invalidQuery = "INVALID_QUERY"

    /// `400`: a path parameter did not parse.
    public static let invalidPath = "INVALID_PATH"

    /// `400`: the request body could not be read or is not JSON.
    public static let invalidRequestBody = "INVALID_REQUEST_BODY"

    /// `415`: the request body's content type is not accepted.
    public static let unsupportedMediaType = "UNSUPPORTED_MEDIA_TYPE"

    /// `422`: the JSON body does not match what the route accepts.
    public static let unprocessableBody = "UNPROCESSABLE_BODY"
}
