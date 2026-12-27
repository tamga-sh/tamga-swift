import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Streams one artifact from its presigned storage URL.
///
/// The seam behind `TamgaClient.downloadArtifact(_:ttl:fetcher:into:)`. It is separate from
/// `HTTPRequestPerforming`, which buffers a whole response and caps it at 32 MiB.
public protocol ArtifactFetching: Sendable {
    /// Sends `request` and hands the body of a `200` response to `consume`, chunk by chunk and
    /// in order. For any other status return the response without calling `consume`. Do not
    /// follow redirects, add no credential, and stop the transfer and rethrow when `consume`
    /// throws.
    func fetch(
        _ request: URLRequest, consume: @escaping @Sendable (Data) throws -> Void
    ) async throws -> HTTPURLResponse
}

/// The default `ArtifactFetching`, backed by a `URLSession` of its own.
///
/// A transfer is bounded by inactivity, not by total duration: a large installer on a slow link
/// finishes, a stalled one fails after `idleTimeout` seconds without data.
public struct URLSessionArtifactFetcher: ArtifactFetching {
    private let idleTimeout: TimeInterval

    public init(idleTimeout: TimeInterval = TamgaClient.defaultTimeout) {
        self.idleTimeout = idleTimeout
    }

    public func fetch(
        _ request: URLRequest, consume: @escaping @Sendable (Data) throws -> Void
    ) async throws -> HTTPURLResponse {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = idleTimeout
        configuration.httpShouldSetCookies = false
        let delegate = ArtifactStreamDelegate(consume: consume)
        let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let task = session.dataTask(with: request)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                delegate.start(task, continuation: continuation)
            }
        } onCancel: {
            task.cancel()
        }
    }
}

/// Feeds one task's body to `consume`. The delegate queue is serial, so chunks arrive in order.
private final class ArtifactStreamDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let consume: @Sendable (Data) throws -> Void
    private let lock = NSLock()
    private var response: HTTPURLResponse?
    private var failure: (any Error)?
    private var continuation: CheckedContinuation<HTTPURLResponse, any Error>?

    init(consume: @escaping @Sendable (Data) throws -> Void) {
        self.consume = consume
        super.init()
    }

    func start(_ task: URLSessionTask, continuation: CheckedContinuation<HTTPURLResponse, any Error>) {
        lock.withLock { self.continuation = continuation }
        task.resume()
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        let http = response as? HTTPURLResponse
        lock.withLock { self.response = http }
        completionHandler(http?.statusCode == 200 ? .allow : .cancel)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let wanted = lock.withLock { failure == nil && response?.statusCode == 200 }
        guard wanted else { return }
        do {
            try consume(data)
        } catch {
            lock.withLock { failure = error }
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        let (continuation, failure, response) = lock.withLock {
            let pending = self.continuation
            self.continuation = nil
            return (pending, self.failure, self.response ?? task.response as? HTTPURLResponse)
        }
        guard let continuation else { return }
        if let failure {
            continuation.resume(throwing: failure)
        } else if let response, response.statusCode != 200 {
            // Cancelled above on purpose: the status is the answer.
            continuation.resume(returning: response)
        } else if let error {
            continuation.resume(throwing: error)
        } else if let response {
            continuation.resume(returning: response)
        } else {
            continuation.resume(throwing: TamgaError.transport(
                message: "Response was not an HTTP response.", underlying: nil))
        }
    }
}
