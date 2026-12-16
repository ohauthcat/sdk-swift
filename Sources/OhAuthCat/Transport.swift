import Foundation

/// The HTTP seam; `URLSessionTransport` in apps, a fake in tests.
public protocol HTTPTransport: Sendable {
    func postForm(_ url: URL, form: [String: String]) async throws -> (status: Int, body: Data)
    /// Like `postForm`, with the Retry-After header. Optional: the default
    /// calls `postForm`, and its failures are never treated as pre-connection.
    func sendForm(_ url: URL, form: [String: String]) async throws -> HTTPFormResponse
    /// Calls a protected resource with an access token (RFC 6750). Optional:
    /// the default posts it as the form-encoded `access_token` (§2.2).
    func sendBearer(_ url: URL, accessToken: String) async throws -> HTTPFormResponse
}

public extension HTTPTransport {
    func sendForm(_ url: URL, form: [String: String]) async throws -> HTTPFormResponse {
        do {
            let (status, body) = try await postForm(url, form: form)
            return HTTPFormResponse(status: status, body: body)
        } catch let e as OhAuthCatError {
            if case .network(let m) = e { throw TransportFailure(preConnection: false, message: m) }
            throw e
        }
    }

    func sendBearer(_ url: URL, accessToken: String) async throws -> HTTPFormResponse {
        try await sendForm(url, form: ["access_token": accessToken])
    }
}

/// URL errors raised before any byte of the request left the device.
let preConnectionURLErrors: Set<URLError.Code> = [
    .cannotFindHost, .dnsLookupFailed, .cannotConnectToHost, .notConnectedToInternet,
]

/// The SDK version, kept in step with the other SDKs.
public let ohAuthCatSDKVersion = "0.0.5"

/// Headers sent on every token-endpoint request, so the edge can tell SDK traffic apart.
let formRequestHeaders: [String: String] = [
    "Content-Type": "application/x-www-form-urlencoded",
    "Accept": "application/json",
    "User-Agent": "ohauthcat-sdk-swift/\(ohAuthCatSDKVersion)",
]

public struct URLSessionTransport: HTTPTransport {
    let session: URLSession
    public init(session: URLSession = .shared) { self.session = session }

    public func postForm(_ url: URL, form: [String: String]) async throws -> (status: Int, body: Data) {
        do {
            let r = try await sendForm(url, form: form)
            return (r.status, r.body)
        } catch let f as TransportFailure {
            throw OhAuthCatError.network(f.message)
        }
    }

    public func sendForm(_ url: URL, form: [String: String]) async throws -> HTTPFormResponse {
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        for (name, value) in formRequestHeaders {
            req.setValue(value, forHTTPHeaderField: name)
        }
        req.httpBody = formEncode(form).data(using: .utf8)
        req.timeoutInterval = 30
        do {
            let (data, resp) = try await session.data(for: req)
            let http = resp as? HTTPURLResponse
            return HTTPFormResponse(status: http?.statusCode ?? 0, body: data,
                                    retryAfter: http?.value(forHTTPHeaderField: "Retry-After"))
        } catch let e as URLError {
            throw TransportFailure(preConnection: preConnectionURLErrors.contains(e.code), message: e.localizedDescription)
        } catch {
            throw TransportFailure(preConnection: false, message: error.localizedDescription)
        }
    }
}

extension URLSessionTransport {
    /// GET with the `Authorization: Bearer` header (RFC 6750 §2.1).
    public func sendBearer(_ url: URL, accessToken: String) async throws -> HTTPFormResponse {
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("Bearer " + accessToken, forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue(formRequestHeaders["User-Agent"], forHTTPHeaderField: "User-Agent")
        req.timeoutInterval = 30
        do {
            let (data, resp) = try await session.data(for: req)
            let http = resp as? HTTPURLResponse
            return HTTPFormResponse(status: http?.statusCode ?? 0, body: data,
                                    retryAfter: http?.value(forHTTPHeaderField: "Retry-After"))
        } catch let e as URLError {
            throw TransportFailure(preConnection: preConnectionURLErrors.contains(e.code), message: e.localizedDescription)
        } catch {
            throw TransportFailure(preConnection: false, message: error.localizedDescription)
        }
    }
}

func formEncode(_ form: [String: String]) -> String {
    var allowed = CharacterSet.alphanumerics
    allowed.insert(charactersIn: "-._~")
    return form.sorted(by: { $0.key < $1.key }).map { k, v in
        (k.addingPercentEncoding(withAllowedCharacters: allowed) ?? "") + "="
            + (v.addingPercentEncoding(withAllowedCharacters: allowed) ?? "")
    }.joined(separator: "&")
}

/// Token endpoint client (RFC 6749 §4.1.3, §6; RFC 7009).
struct TokenClient: Sendable {
    let configuration: Configuration
    let transport: HTTPTransport
    let now: @Sendable () -> Date
    var retrier = Retrier()

    /// Sends through the SDK's one retry layer; see `CallKind` and `oneTimeGrants`.
    private func send(_ url: URL, form: [String: String], _ kind: CallKind) async throws -> (Int, Data) {
        let r = try await retrier.send(kind, now: now, errorCode: { r in
            if case .server(let code, _) = Self.error(status: r.status, body: r.body) { return code.rawValue }
            return nil
        }) { try await transport.sendForm(url, form: form) }
        return (r.status, r.body)
    }

    func exchange(code: String, verifier: String) async throws -> TokenSet {
        try await tokenRequest([
            "grant_type": "authorization_code", "code": code, "code_verifier": verifier,
            "redirect_uri": configuration.redirectURI.absoluteString, "client_id": configuration.clientID,
        ], previousRefresh: nil)
    }

    func refresh(_ refreshToken: String, previousIDToken: String?) async throws -> TokenSet {
        let t = try await tokenRequest([
            "grant_type": "refresh_token", "refresh_token": refreshToken, "client_id": configuration.clientID,
        ], previousRefresh: refreshToken)
        // A refresh may omit the ID token; keep the last one.
        return TokenSet(accessToken: t.accessToken, refreshToken: t.refreshToken, idToken: t.idToken ?? previousIDToken,
                        expiresAt: t.expiresAt)
    }

    func revoke(_ token: String, hint: String) async throws {
        guard let url = configuration.revocationEndpoint else { return }
        // Revocation is idempotent (RFC 7009), so transient failures retry.
        let (status, body) = try await send(url, form: [
            "token": token, "token_type_hint": hint, "client_id": configuration.clientID,
        ], .idempotent)
        guard (200..<300).contains(status) else { throw Self.error(status: status, body: body) }
    }

    private func tokenRequest(_ form: [String: String], previousRefresh: String?) async throws -> TokenSet {
        let kind: CallKind = oneTimeGrants.contains(form["grant_type"] ?? "") ? .oneTime : .idempotent
        let (status, body) = try await send(configuration.tokenEndpoint, form: form, kind)
        guard (200..<300).contains(status) else { throw Self.error(status: status, body: body) }
        guard let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let access = obj["access_token"] as? String, !access.isEmpty,
              (obj["token_type"] as? String)?.lowercased() == "bearer"
        else { throw OhAuthCatError.invalidResponse }
        let expiresIn = (obj["expires_in"] as? NSNumber)?.doubleValue ?? 600
        let refresh = (obj["refresh_token"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let id = (obj["id_token"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        return TokenSet(accessToken: access, refreshToken: refresh ?? previousRefresh, idToken: id,
                        expiresAt: now().timeIntervalSince1970 + expiresIn)
    }

    /// OIDC UserInfo with the access token. Reading is safe to repeat.
    /// Any 401 is `invalid_token` (a 401 without credentials has no body).
    func userInfo(accessToken: String) async throws -> UserInfo {
        guard let url = configuration.userInfoEndpoint else {
            throw OhAuthCatError.invalidConfiguration("this issuer has no userinfo endpoint")
        }
        let r = try await retrier.send(.idempotent, now: now, errorCode: { _ in nil }) {
            try await transport.sendBearer(url, accessToken: accessToken)
        }
        if r.status == 401 { throw OhAuthCatError.server(code: .invalidToken, status: 401) }
        guard (200..<300).contains(r.status) else { throw Self.error(status: r.status, body: r.body) }
        guard let obj = try? JSONSerialization.jsonObject(with: r.body) as? [String: Any],
              let info = UserInfo(claims: obj)
        else { throw OhAuthCatError.invalidResponse }
        return info
    }

    static func error(status: Int, body: Data) -> OhAuthCatError {
        if let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any] {
            if let code = obj["error"] as? String { return .server(code: ErrorCode(rawValue: code), status: status) }
            if let err = obj["error"] as? [String: Any], let code = err["code"] as? String {
                return .server(code: ErrorCode(rawValue: code), status: status)
            }
        }
        return .server(code: status >= 500 ? .serverError : .invalidRequest, status: status)
    }
}
