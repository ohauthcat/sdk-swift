import Foundation

/// One HTTP response as the retry loop needs it.
public struct HTTPFormResponse: Sendable, Equatable {
    public let status: Int
    public let body: Data
    /// The raw `Retry-After` header, when the server sent one.
    public let retryAfter: String?

    public init(status: Int, body: Data, retryAfter: String? = nil) {
        self.status = status
        self.body = body
        self.retryAfter = retryAfter
    }
}

/// The body of a token answer holds the tokens: its text never does.
extension HTTPFormResponse: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "HTTPFormResponse(status: \(status))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["status": status]) }
}

/// A failed request. `preConnection` is true only when the request cannot
/// have reached the server (DNS failure, refused connection, offline).
struct TransportFailure: Error, Equatable {
    let preConnection: Bool
    let message: String
}

/// How safe it is to send a hosted-login call again.
enum CallKind {
    /// Same effect when repeated (token revocation, RFC 7009 §2.2).
    case idempotent
    /// Consumed by the server on first receipt; see `oneTimeGrants`.
    case oneTime
}

/// Token grants never retried once the request may have reached the server:
/// - `authorization_code`: a code is single-use (RFC 6749 §4.1.2); a replay
///   is refused and may revoke the tokens issued from it.
/// - `refresh_token`: core rotates refresh tokens with reuse detection; a
///   replay of a token the server already exchanged revokes the session
///   (`refresh_token_reused`).
/// They retry only failures that happened before a connection was made.
let oneTimeGrants: Set<String> = ["authorization_code", "refresh_token"]

struct RetryPolicy: Sendable, Equatable {
    /// Attempts in total, the first one included.
    var maxAttempts = 4
    var baseDelay: TimeInterval = 0.3
    /// Cap on any single wait, Retry-After included.
    var maxDelay: TimeInterval = 5
}

/// Transient statuses: timeouts, rate limits, gateways, Cloudflare origin errors.
let retryableStatuses: Set<Int> = [408, 429, 502, 503, 504, 520, 522, 524]

/// 500 only when the call is safe to repeat; 409 only while the server
/// reports the same idempotency key in flight. Other 4xx (401 included) are final.
func isRetryableStatus(_ status: Int, safe: Bool, errorCode: String?) -> Bool {
    if retryableStatuses.contains(status) { return true }
    if status == 500 { return safe }
    if status == 409 { return errorCode == "idempotency_key_in_progress" }
    return false
}

private let httpDateFormatter: DateFormatter = {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.timeZone = TimeZone(identifier: "GMT")
    f.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
    return f
}()

/// Retry-After as seconds (delta-seconds or HTTP-date), or nil.
func parseRetryAfter(_ value: String?, now: Date) -> TimeInterval? {
    guard let v = value?.trimmingCharacters(in: .whitespaces), !v.isEmpty else { return nil }
    if v.allSatisfy({ $0.isASCII && $0.isNumber }), let n = Double(v) { return n }
    guard let at = httpDateFormatter.date(from: v) else { return nil }
    return max(0, at.timeIntervalSince(now))
}

/// Wait before retry number `retry` (1-based): base doubling with equal
/// jitter, so the wait lies in [d/2, d], capped at `maxDelay`.
func backoffDelay(retry: Int, policy: RetryPolicy, random: () -> Double) -> TimeInterval {
    let d = min(policy.maxDelay, policy.baseDelay * pow(2, Double(max(0, retry - 1))))
    return d / 2 + random() * d / 2
}

/// Retry-After when sent, else backoff; capped at `maxDelay`.
func retryDelay(retry: Int, retryAfter: TimeInterval?, policy: RetryPolicy, random: () -> Double) -> TimeInterval {
    min(policy.maxDelay, max(0, retryAfter ?? backoffDelay(retry: retry, policy: policy, random: random)))
}

/// Token bucket per client: a retry spends one token, a success earns a
/// tenth back. When most recent calls fail, calls fail fast.
final class RetryBudget: @unchecked Sendable {
    private let lock = NSLock()
    private let capacity: Double
    private var tokens: Double

    init(capacity: Double = 10) {
        self.capacity = capacity
        tokens = capacity
    }

    func tryAcquire() -> Bool {
        lock.withLock {
            guard tokens >= 1 else { return false }
            tokens -= 1
            return true
        }
    }

    func recordSuccess() { lock.withLock { tokens = min(capacity, tokens + 0.1) } }
}

struct Retrier: Sendable {
    var policy = RetryPolicy()
    var budget = RetryBudget()
    var sleep: @Sendable (TimeInterval) async throws -> Void = { try await Task.sleep(nanoseconds: UInt64($0 * 1e9)) }
    var random: @Sendable () -> Double = { Double.random(in: 0...1) }

    /// The SDK's one retry layer. Returns the last response or throws the
    /// last failure (a `TransportFailure` becomes `OhAuthCatError.network`).
    func send(_ kind: CallKind, now: () -> Date, errorCode: (HTTPFormResponse) -> String?,
              _ op: () async throws -> HTTPFormResponse) async throws -> HTTPFormResponse {
        var attempt = 1
        while true {
            var res: HTTPFormResponse?
            var failure: TransportFailure?
            do { res = try await op() } catch let f as TransportFailure { failure = f }
            let retryable: Bool
            if let res {
                retryable = kind == .idempotent
                    && isRetryableStatus(res.status, safe: true, errorCode: res.status == 409 ? errorCode(res) : nil)
            } else {
                retryable = kind == .idempotent || failure?.preConnection == true
            }
            if !retryable || attempt >= policy.maxAttempts || !budget.tryAcquire() {
                if let res {
                    if (200..<300).contains(res.status) { budget.recordSuccess() }
                    return res
                }
                throw OhAuthCatError.network(failure?.message ?? "request failed")
            }
            let after = res.flatMap { parseRetryAfter($0.retryAfter, now: now()) }
            try await sleep(retryDelay(retry: attempt, retryAfter: after, policy: policy, random: random))
            attempt += 1
        }
    }
}
