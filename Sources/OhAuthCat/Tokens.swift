import Foundation

/// The tokens of one signed-in session. Stored only in the secure store.
public struct TokenSet: Codable, Equatable, Sendable {
    public let accessToken: String
    public let refreshToken: String?
    public let idToken: String?
    /// Seconds since 1970 when the access token expires.
    public let expiresAt: TimeInterval

    public init(accessToken: String, refreshToken: String?, idToken: String?, expiresAt: TimeInterval) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.idToken = idToken
        self.expiresAt = expiresAt
    }

    /// True when the access token expires within `leeway` seconds.
    public func isExpired(now: Date, leeway: TimeInterval = 30) -> Bool {
        now.timeIntervalSince1970 + leeway >= expiresAt
    }
}

/// The text of a token set never holds a token, so that a log doesn't either.
extension TokenSet: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "TokenSet(expiresAt: \(expiresAt))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["expiresAt": expiresAt]) }
}

/// The signed-in user, read from the ID token claims.
public struct User: Equatable, Sendable {
    public let id: String
    public let email: String?
    public let emailVerified: Bool?
    public let name: String?
    public let organizationID: String?
    public let role: String?
    public let roles: [String]
    public let permissions: [String]
    public let sessionID: String?
}

/// Claims from the OIDC UserInfo endpoint (OIDC Core §5.3). `sub` is
/// always present; the others depend on the scopes granted.
public struct UserInfo: Equatable, Sendable {
    public let sub: String
    public let email: String?
    public let emailVerified: Bool?
    public let name: String?
    public let givenName: String?
    public let familyName: String?

    public init(sub: String, email: String? = nil, emailVerified: Bool? = nil, name: String? = nil,
                givenName: String? = nil, familyName: String? = nil) {
        self.sub = sub
        self.email = email
        self.emailVerified = emailVerified
        self.name = name
        self.givenName = givenName
        self.familyName = familyName
    }

    /// Nil when `sub` is missing or empty; claims of the wrong type are dropped.
    init?(claims c: [String: Any]) {
        guard let sub = c["sub"] as? String, !sub.isEmpty else { return nil }
        func str(_ k: String) -> String? { (c[k] as? String).flatMap { $0.isEmpty ? nil : $0 } }
        self.init(sub: sub, email: str("email"), emailVerified: c["email_verified"] as? Bool, name: str("name"),
                  givenName: str("given_name"), familyName: str("family_name"))
    }
}

/// Decoded, validated JWT claims. The ID token comes straight from the
/// token endpoint over TLS, so its signature is not checked on the device
/// (OIDC Core §3.1.3.7); iss, aud, exp and nonce are.
struct JWTClaims {
    let raw: [String: Any]

    init(jwt: String) throws {
        let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let data = Data(base64URLEncoded: String(parts[1])),
              let obj = try? JSONSerialization.jsonObject(with: data), let dict = obj as? [String: Any]
        else { throw OhAuthCatError.invalidIDToken("malformed") }
        raw = dict
    }

    func string(_ k: String) -> String? { raw[k] as? String }
    func strings(_ k: String) -> [String] {
        if let a = raw[k] as? [String] { return a }
        if let s = raw[k] as? String { return s.split(separator: " ").map(String.init) }
        return []
    }
    func number(_ k: String) -> Double? { (raw[k] as? NSNumber)?.doubleValue }

    func validateIDToken(issuer: String, clientID: String, nonce: String?, now: Date, leeway: TimeInterval = 60) throws {
        guard string("iss") == issuer else { throw OhAuthCatError.invalidIDToken("iss") }
        let aud = strings("aud")
        guard aud.contains(clientID) else { throw OhAuthCatError.invalidIDToken("aud") }
        if aud.count > 1, string("azp") != clientID { throw OhAuthCatError.invalidIDToken("azp") }
        guard let exp = number("exp"), exp + leeway > now.timeIntervalSince1970 else {
            throw OhAuthCatError.invalidIDToken("exp")
        }
        if let nonce {
            guard let got = string("nonce"), constantTimeEqual(got, nonce) else {
                throw OhAuthCatError.invalidIDToken("nonce")
            }
        }
        guard let sub = string("sub"), !sub.isEmpty else { throw OhAuthCatError.invalidIDToken("sub") }
    }

    var user: User? {
        guard let sub = string("sub") else { return nil }
        return User(id: sub, email: string("email"), emailVerified: raw["email_verified"] as? Bool,
                    name: string("name"), organizationID: string("org_id"), role: string("role"),
                    roles: strings("roles"), permissions: strings("permissions"), sessionID: string("sid"))
    }
}
