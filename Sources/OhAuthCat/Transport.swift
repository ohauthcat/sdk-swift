import Foundation

/// The HTTP seam; `URLSessionTransport` in apps, a fake in tests.
public protocol HTTPTransport: Sendable {
    func postForm(_ url: URL, form: [String: String]) async throws -> (status: Int, body: Data)
}

/// The SDK version, kept in step with the other SDKs.
public let ohAuthCatSDKVersion = "0.0.2"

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
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        for (name, value) in formRequestHeaders {
            req.setValue(value, forHTTPHeaderField: name)
        }
        req.httpBody = formEncode(form).data(using: .utf8)
        req.timeoutInterval = 30
        do {
            let (data, resp) = try await session.data(for: req)
            return ((resp as? HTTPURLResponse)?.statusCode ?? 0, data)
        } catch {
            throw OhAuthCatError.network(error.localizedDescription)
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
        let (status, body) = try await transport.postForm(url, form: [
            "token": token, "token_type_hint": hint, "client_id": configuration.clientID,
        ])
        guard (200..<300).contains(status) else { throw Self.error(status: status, body: body) }
    }

    private func tokenRequest(_ form: [String: String], previousRefresh: String?) async throws -> TokenSet {
        let (status, body) = try await transport.postForm(configuration.tokenEndpoint, form: form)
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
