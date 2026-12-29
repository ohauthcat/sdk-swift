import Foundation

/// Errors raised by the OhAuthCat mobile SDK.
///
/// Server errors carry the stable code from the OhAuthCat error catalogue
/// (or the RFC 6749 OAuth error code the token endpoint answers with), so
/// apps can branch on `code` without parsing messages. A later version can
/// add a case, so a `switch` over it needs a `default` branch.
public enum OhAuthCatError: Error, Equatable, Sendable {
    /// The configuration is invalid (for example a non-https issuer).
    case invalidConfiguration(String)
    /// The user closed the browser before finishing the sign-in.
    case cancelled
    /// The callback URL did not match the configured redirect URI.
    case redirectMismatch
    /// The `state` in the callback did not match the one this SDK sent.
    case stateMismatch
    /// The callback named an issuer other than the configured one (RFC 9207).
    case issuerMismatch
    /// The callback carried no authorization code.
    case missingCode
    /// The ID token failed validation (issuer, audience, expiry or nonce).
    case invalidIDToken(String)
    /// The sign-in asked for an organization and the ID token is for another one, or for none.
    case organizationMismatch
    /// Another sign-in is still open.
    case signInInProgress
    /// No signed-in session is stored.
    case notSignedIn
    /// The server answered with an error code.
    case server(code: ErrorCode, status: Int)
    /// The network failed or the request timed out.
    case network(String)
    /// The server answered with a body this SDK could not read.
    case invalidResponse
    /// The secure token store failed.
    case storage(String)
    /// The UserInfo response named a `sub` other than the ID token's (OIDC Core §5.3.2).
    case userInfoSubjectMismatch
    /// Passkeys are not available (no backend configured, or the platform refused).
    case passkeyUnavailable(String)
}

/// A stable error code from the OhAuthCat error catalogue or RFC 6749.
public struct ErrorCode: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }
    public var description: String { rawValue }

    // RFC 6749 §5.2 token endpoint errors.
    public static let invalidRequest = ErrorCode(rawValue: "invalid_request")
    public static let invalidClient = ErrorCode(rawValue: "invalid_client")
    public static let invalidGrant = ErrorCode(rawValue: "invalid_grant")
    public static let unauthorizedClient = ErrorCode(rawValue: "unauthorized_client")
    public static let unsupportedGrantType = ErrorCode(rawValue: "unsupported_grant_type")
    public static let invalidScope = ErrorCode(rawValue: "invalid_scope")
    public static let accessDenied = ErrorCode(rawValue: "access_denied")
    public static let serverError = ErrorCode(rawValue: "server_error")
    public static let temporarilyUnavailable = ErrorCode(rawValue: "temporarily_unavailable")
    /// RFC 6750 §3.1: the access token is expired, revoked or otherwise invalid.
    public static let invalidToken = ErrorCode(rawValue: "invalid_token")
    public static let loginRequired = ErrorCode(rawValue: "login_required")
    public static let consentRequired = ErrorCode(rawValue: "consent_required")

    // OhAuthCat error catalogue codes reachable from end-user sign-in.
    public static let redirectURINotAllowed = ErrorCode(rawValue: "redirect_uri_not_allowed")
    public static let refreshTokenReused = ErrorCode(rawValue: "refresh_token_reused")
    public static let userBlocked = ErrorCode(rawValue: "user_blocked")
    public static let userCredentialsInvalid = ErrorCode(rawValue: "user_credentials_invalid")
    public static let userCodeInvalid = ErrorCode(rawValue: "user_code_invalid")
    public static let userFactorInvalid = ErrorCode(rawValue: "user_factor_invalid")
    public static let mfaRequired = ErrorCode(rawValue: "mfa_required")
    public static let signInBlocked = ErrorCode(rawValue: "sign_in_blocked")
    public static let botChallengeFailed = ErrorCode(rawValue: "bot_challenge_failed")
    public static let oauthThirdPartyDenied = ErrorCode(rawValue: "oauth_third_party_denied")
    public static let organizationNotFound = ErrorCode(rawValue: "organization_not_found")
    public static let rateLimited = ErrorCode(rawValue: "rate_limited")

    /// True when the session is gone and the user must sign in again.
    /// `unauthorized_client` comes from a refresh on the OAuth issuer when the
    /// client is no longer registered for the refresh grant; retrying cannot help.
    /// `invalid_token` comes from UserInfo when the session behind the access token has ended.
    public var requiresSignIn: Bool {
        [.invalidGrant, .unauthorizedClient, .invalidToken, .refreshTokenReused, .userBlocked, .loginRequired].contains(self)
    }
}
