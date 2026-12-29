import CryptoKit
import Foundation
import Security

public enum Random {
    /// 32 bytes from the system CSPRNG, base64url without padding.
    public static func token(byteCount: Int = 32) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        precondition(status == errSecSuccess, "system random generator failed")
        return Data(bytes).base64URLEncoded()
    }
}

extension Data {
    func base64URLEncoded() -> String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    init?(base64URLEncoded s: String) {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        self.init(base64Encoded: b)
    }
}

/// RFC 7636 PKCE with S256.
public struct PKCE: Sendable {
    public let verifier: String
    public let challenge: String

    public init(verifier: String = Random.token()) {
        self.verifier = verifier
        self.challenge = PKCE.challenge(for: verifier)
    }

    public static func challenge(for verifier: String) -> String {
        Data(SHA256.hash(data: Data(verifier.utf8))).base64URLEncoded()
    }
}

/// The text of a PKCE pair never holds the verifier, so that a log doesn't either.
extension PKCE: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "PKCE(challenge: \(challenge))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["challenge": challenge]) }
}

/// One in-flight authorization: the URL to open plus the secrets that
/// bind the callback to it. Never persisted.
public struct AuthorizationRequest: Sendable {
    public let url: URL
    public let state: String
    public let nonce: String
    public let pkce: PKCE
    public let organizationID: String?

    public init(configuration c: Configuration, organizationID: String? = nil, prompt: String? = nil,
                state: String = Random.token(), nonce: String = Random.token(), pkce: PKCE = PKCE()) {
        var items = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: c.clientID),
            URLQueryItem(name: "redirect_uri", value: c.redirectURI.absoluteString),
            URLQueryItem(name: "code_challenge", value: pkce.challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "nonce", value: nonce),
        ]
        items.append(URLQueryItem(name: "scope", value: c.requestedScope))
        if let org = organizationID?.trimmingCharacters(in: .whitespaces), !org.isEmpty {
            items.append(URLQueryItem(name: "organization_id", value: org))
        }
        if let prompt { items.append(URLQueryItem(name: "prompt", value: prompt)) }
        var comps = URLComponents(url: c.authorizationEndpoint, resolvingAgainstBaseURL: false)!
        comps.queryItems = items
        // URLComponents leaves '+' unescaped; encode it so it is not read as a space.
        comps.percentEncodedQuery = comps.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
        self.url = comps.url!
        self.state = state
        self.nonce = nonce
        self.pkce = pkce
        self.organizationID = organizationID
    }

    /// Validates the redirect the browser returned and extracts the code.
    public func code(from callback: URL, configuration c: Configuration) throws -> String {
        guard Self.sameEndpoint(callback, c.redirectURI) else { throw OhAuthCatError.redirectMismatch }
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ name: String) -> String? { items.first(where: { $0.name == name })?.value }
        // State is checked before anything else the callback says, including errors.
        guard let got = value("state"), constantTimeEqual(got, state) else { throw OhAuthCatError.stateMismatch }
        if let iss = value("iss"), iss != c.issuer { throw OhAuthCatError.issuerMismatch }
        if let err = value("error"), !err.isEmpty {
            throw OhAuthCatError.server(code: ErrorCode(rawValue: err), status: 0)
        }
        guard let code = value("code"), !code.isEmpty else { throw OhAuthCatError.missingCode }
        return code
    }

    /// Scheme, host, port and path must match exactly (the server matches
    /// redirect URIs exactly too).
    static func sameEndpoint(_ a: URL, _ b: URL) -> Bool {
        a.scheme?.lowercased() == b.scheme?.lowercased() && a.host?.lowercased() == b.host?.lowercased()
            && a.port == b.port && normalizedPath(a) == normalizedPath(b)
    }

    private static func normalizedPath(_ u: URL) -> String {
        URLComponents(url: u, resolvingAgainstBaseURL: false)?.percentEncodedPath ?? ""
    }
}

func constantTimeEqual(_ a: String, _ b: String) -> Bool {
    let x = Array(a.utf8), y = Array(b.utf8)
    guard x.count == y.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<x.count { diff |= x[i] ^ y[i] }
    return diff == 0
}
