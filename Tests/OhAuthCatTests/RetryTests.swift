import Foundation
import XCTest
@testable import OhAuthCat

/// Replays scripted outcomes: a response, or a transport failure.
final class ScriptedTransport: HTTPTransport, @unchecked Sendable {
    enum Step { case response(Int, String?), failure(preConnection: Bool) }
    private let lock = NSLock()
    private var steps: [Step]
    private(set) var forms: [[String: String]] = []
    init(_ steps: [Step]) { self.steps = steps }

    func postForm(_ url: URL, form: [String: String]) async throws -> (status: Int, body: Data) {
        let r = try await sendForm(url, form: form)
        return (r.status, r.body)
    }

    func sendForm(_ url: URL, form: [String: String]) async throws -> HTTPFormResponse {
        let step: Step = lock.withLock {
            forms.append(form)
            return steps.count > 1 ? steps.removeFirst() : steps[0]
        }
        switch step {
        case .response(let status, let retryAfter):
            return HTTPFormResponse(status: status, body: status == 200 ? tokenBody() : Data(), retryAfter: retryAfter)
        case .failure(let pre):
            throw TransportFailure(preConnection: pre, message: "offline")
        }
    }

    var count: Int { lock.withLock { forms.count } }
}

final class Waits: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [TimeInterval] = []
    func add(_ v: TimeInterval) { lock.withLock { values.append(v) } }
    var all: [TimeInterval] { lock.withLock { values } }
}

final class RetryTests: XCTestCase {
    func client(_ t: ScriptedTransport, waits: Waits = Waits(), budget: RetryBudget = RetryBudget(),
                mode: IssuerMode = .oauth(environmentID: "env_1")) throws -> TokenClient {
        var c = TokenClient(configuration: try config(mode), transport: t, now: { fixedNow })
        c.retrier.sleep = { waits.add($0) }
        c.retrier.random = { 0.5 }
        c.retrier.budget = budget
        return c
    }

    func testStatusClassification() {
        for s in [408, 429, 502, 503, 504, 520, 522, 524] { XCTAssertTrue(isRetryableStatus(s, safe: false, errorCode: nil)) }
        for s in [400, 401, 403, 404, 409, 422, 501] { XCTAssertFalse(isRetryableStatus(s, safe: true, errorCode: nil)) }
        XCTAssertTrue(isRetryableStatus(500, safe: true, errorCode: nil))
        XCTAssertFalse(isRetryableStatus(500, safe: false, errorCode: nil))
        XCTAssertTrue(isRetryableStatus(409, safe: false, errorCode: "idempotency_key_in_progress"))
    }

    func testRetryAfterParsing() {
        XCTAssertEqual(parseRetryAfter("2", now: fixedNow), 2)
        XCTAssertEqual(parseRetryAfter("Fri, 15 Jan 2027 08:00:03 GMT",
                                       now: fixedNow), 3)
        XCTAssertEqual(parseRetryAfter("Thu, 01 Jan 1970 00:00:00 GMT", now: fixedNow), 0)
        XCTAssertNil(parseRetryAfter(nil, now: fixedNow))
        XCTAssertNil(parseRetryAfter("soon", now: fixedNow))
        XCTAssertNil(parseRetryAfter("-1", now: fixedNow))
    }

    func testBackoffJitterBounds() {
        let p = RetryPolicy()
        XCTAssertEqual(backoffDelay(retry: 1, policy: p, random: { 0 }), 0.15, accuracy: 1e-9)
        XCTAssertEqual(backoffDelay(retry: 1, policy: p, random: { 1 }), 0.3, accuracy: 1e-9)
        XCTAssertEqual(backoffDelay(retry: 3, policy: p, random: { 1 }), 1.2, accuracy: 1e-9)
        XCTAssertEqual(backoffDelay(retry: 20, policy: p, random: { 1 }), 5, accuracy: 1e-9)
        XCTAssertEqual(retryDelay(retry: 1, retryAfter: 60, policy: p, random: { 0 }), 5)
    }

    func testRevocationRetriesUpToFourAttempts() async throws {
        let t = ScriptedTransport([.response(503, nil)])
        let waits = Waits()
        do { try await client(t, waits: waits).revoke("rt9", hint: "refresh_token"); XCTFail("expected failure") } catch {}
        XCTAssertEqual(t.count, 4)
        XCTAssertEqual(waits.all.map { ($0 * 1000).rounded() }, [225, 450, 900])
        XCTAssertEqual(Set(t.forms.map { $0["token"] ?? "" }), ["rt9"])
    }

    func testRevocationHonoursRetryAfterAndStops() async throws {
        let t = ScriptedTransport([.response(429, "1"), .response(200, nil)])
        let waits = Waits()
        try await client(t, waits: waits).revoke("rt9", hint: "refresh_token")
        XCTAssertEqual(t.count, 2)
        XCTAssertEqual(waits.all, [1])
    }

    func testOtherClientErrorsAreFinal() async throws {
        for s in [400, 401, 403] {
            let t = ScriptedTransport([.response(s, nil), .response(200, nil)])
            do { try await client(t).revoke("rt9", hint: "refresh_token"); XCTFail("expected failure") } catch {}
            XCTAssertEqual(t.count, 1)
        }
    }

    func testRefreshAndExchangeAreSentOnceAfterReachingTheServer() async throws {
        for step in [ScriptedTransport.Step.response(503, nil), .response(500, nil), .failure(preConnection: false)] {
            let t = ScriptedTransport([step])
            let c = try client(t)
            do { _ = try await c.refresh("rt0", previousIDToken: nil); XCTFail("expected failure") } catch {}
            do { _ = try await c.exchange(code: "c1", verifier: "v") ; XCTFail("expected failure") } catch {}
            XCTAssertEqual(t.count, 2)
        }
        XCTAssertEqual(oneTimeGrants, ["authorization_code", "refresh_token"])
    }

    func testOneTimeGrantsRetryPreConnectionFailures() async throws {
        let t = ScriptedTransport([.failure(preConnection: true), .response(200, nil)])
        let tokens = try await client(t).refresh("rt0", previousIDToken: nil)
        XCTAssertEqual(tokens.accessToken, "at1")
        XCTAssertEqual(t.count, 2)
        XCTAssertEqual(t.forms.map { $0["refresh_token"] ?? "" }, ["rt0", "rt0"])
    }

    func testNetworkFailureSurfacesAsNetworkError() async throws {
        let t = ScriptedTransport([.failure(preConnection: false)])
        do { _ = try await client(t).refresh("rt0", previousIDToken: nil); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .network("offline"))
        }
    }

    func testBudgetFailsFast() async throws {
        let budget = RetryBudget(capacity: 2)
        let t = ScriptedTransport([.response(503, nil)])
        let c = try client(t, budget: budget)
        try? await c.revoke("rt9", hint: "refresh_token")
        XCTAssertEqual(t.count, 3)
        try? await c.revoke("rt9", hint: "refresh_token")
        XCTAssertEqual(t.count, 4)
    }

    func testMaxRetriesConfiguration() throws {
        XCTAssertEqual(try config().maxRetries, 3)
        for bad in [-1, 11] {
            XCTAssertThrowsError(try Configuration(loginOrigin: URL(string: "https://login.example.com")!, clientID: "pk",
                                                   redirectURI: URL(string: "com.example.app:/cb")!, maxRetries: bad))
        }
    }

    func testMaxRetriesZeroTurnsRetriesOff() async throws {
        let t = ScriptedTransport([.response(503, nil)])
        var c = try client(t)
        c.retrier.policy.maxAttempts = 1
        try? await c.revoke("rt9", hint: "refresh_token")
        XCTAssertEqual(t.count, 1)
    }
}
