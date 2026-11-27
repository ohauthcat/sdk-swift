import Foundation

/// Which OhAuthCat issuer the app signs in against.
public enum IssuerMode: Equatable, Sendable {
    /// End-user auth (hosted login): `client_id` is the environment's
    /// publishable key; endpoints `/user_management/authorize` and `/token`.
    case userManagement
    /// The environment's OAuth 2.1 / OIDC provider: issuer
    /// `<origin>/oauth/<environmentID>`, with revocation and userinfo.
    case oauth(environmentID: String)
}

/// SDK configuration. All URLs are validated in `init`.
public struct Configuration: Equatable, Sendable {
    /// The hosted login origin, for example `https://login.ohauthcat.com`.
    public let loginOrigin: URL
    public let clientID: String
    public let redirectURI: URL
    public let mode: IssuerMode
    public let scopes: [String]
    /// Retries after the first attempt for calls safe to repeat (revocation,
    /// and code exchange or refresh only when no connection was made). 0 turns retries off.
    public let maxRetries: Int

    public init(loginOrigin: URL, clientID: String, redirectURI: URL, mode: IssuerMode = .userManagement,
                scopes: [String] = ["openid", "profile", "email"], maxRetries: Int = 3) throws {
        guard (0...10).contains(maxRetries) else {
            throw OhAuthCatError.invalidConfiguration("maxRetries must be from 0 to 10")
        }
        guard loginOrigin.scheme == "https" || Configuration.isLoopback(loginOrigin), loginOrigin.host != nil else {
            throw OhAuthCatError.invalidConfiguration("loginOrigin must be an https URL")
        }
        let trimmed = clientID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw OhAuthCatError.invalidConfiguration("clientID is required") }
        guard let scheme = redirectURI.scheme?.lowercased(), !scheme.isEmpty, redirectURI.fragment == nil else {
            throw OhAuthCatError.invalidConfiguration("redirectURI must be absolute and carry no fragment")
        }
        if scheme == "http" && !Configuration.isLoopback(redirectURI) {
            throw OhAuthCatError.invalidConfiguration("redirectURI must not be plain http")
        }
        if case .oauth(let env) = mode, env.trimmingCharacters(in: .whitespaces).isEmpty {
            throw OhAuthCatError.invalidConfiguration("environmentID is required in oauth mode")
        }
        self.loginOrigin = loginOrigin
        self.clientID = trimmed
        self.redirectURI = redirectURI
        self.mode = mode
        self.scopes = scopes
        self.maxRetries = maxRetries
    }

    static func isLoopback(_ url: URL) -> Bool {
        url.scheme == "http" && ["127.0.0.1", "localhost", "::1", "[::1]"].contains(url.host ?? "")
    }

    private var origin: String {
        var s = loginOrigin.absoluteString
        while s.hasSuffix("/") { s.removeLast() }
        return s
    }

    /// The issuer the ID token's `iss` (and the callback `iss`) must equal.
    public var issuer: String {
        switch mode {
        case .userManagement: return origin
        case .oauth(let env): return origin + "/oauth/" + env
        }
    }

    public var authorizationEndpoint: URL {
        switch mode {
        case .userManagement: return URL(string: origin + "/user_management/authorize")!
        case .oauth: return URL(string: issuer + "/authorize")!
        }
    }

    public var tokenEndpoint: URL {
        switch mode {
        case .userManagement: return URL(string: origin + "/user_management/token")!
        case .oauth: return URL(string: issuer + "/token")!
        }
    }

    /// RFC 7009 revocation.
    public var revocationEndpoint: URL? {
        switch mode {
        case .userManagement: return URL(string: origin + "/user_management/revoke")!
        case .oauth: return URL(string: issuer + "/revoke")!
        }
    }

    /// OIDC RP-initiated logout: the issuer's `end_session_endpoint`.
    public var endSessionEndpoint: URL? {
        switch mode {
        case .userManagement: return URL(string: origin + "/user_management/logout")!
        case .oauth: return URL(string: issuer + "/logout")!
        }
    }

    public var userInfoEndpoint: URL? {
        if case .oauth = mode { return URL(string: issuer + "/userinfo")! }
        return nil
    }
}
