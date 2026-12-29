import Foundation

/// End-user sign-in for iOS and macOS apps.
///
/// One client per app. All state changes are serialized by the actor, and
/// concurrent `accessToken()` callers share one refresh (single flight).
public actor OhAuthCatClient {
    public let configuration: Configuration
    private let store: TokenStore
    private let tokens: TokenClient
    private let browser: WebAuthenticator
    private let now: @Sendable () -> Date
    private var refreshTask: Task<TokenSet, Error>?
    private var signInInProgress = false

    public init(configuration: Configuration, browser: WebAuthenticator, store: TokenStore = KeychainTokenStore(),
                transport: HTTPTransport = URLSessionTransport(), now: @escaping @Sendable () -> Date = { Date() }) {
        self.configuration = configuration
        self.store = store
        self.browser = browser
        self.now = now
        var tokens = TokenClient(configuration: configuration, transport: transport, now: now)
        tokens.retrier.policy.maxAttempts = configuration.maxRetries + 1
        self.tokens = tokens
    }

    /// Opens the hosted login, validates the callback and stores the tokens.
    /// Pass `organizationID` to sign in to (or switch to) one organization.
    @discardableResult
    public func signIn(organizationID: String? = nil, prompt: String? = nil) async throws -> User {
        guard !signInInProgress else { throw OhAuthCatError.signInInProgress }
        signInInProgress = true
        defer { signInInProgress = false }
        let req = AuthorizationRequest(configuration: configuration, organizationID: organizationID, prompt: prompt)
        let callback = try await browser.authenticate(url: req.url, callbackScheme: configuration.redirectURI.scheme)
        let code = try req.code(from: callback, configuration: configuration)
        let set = try await tokens.exchange(code: code, verifier: req.pkce.verifier)
        guard let id = set.idToken else { throw OhAuthCatError.invalidIDToken("missing") }
        let claims = try JWTClaims(jwt: id)
        try claims.validateIDToken(issuer: configuration.issuer, clientID: configuration.clientID, nonce: req.nonce, now: now())
        // A sign-in asked for one organization must come back from that
        // organization: a missing org_id is refused like a different one.
        if let org = organizationID, claims.string("org_id") != org {
            throw OhAuthCatError.organizationMismatch
        }
        refreshTask?.cancel()
        refreshTask = nil
        try store.save(set)
        guard let user = claims.user else { throw OhAuthCatError.invalidIDToken("sub") }
        return user
    }

    /// Signs in without showing a page (`prompt=none`): a live hosted-login
    /// session completes at once, otherwise it throws `login_required` (or
    /// `interaction_required` when an organization must be chosen).
    @discardableResult
    public func signInSilently(organizationID: String? = nil) async throws -> User {
        try await signIn(organizationID: organizationID, prompt: "none")
    }

    /// Re-runs the hosted login for another organization. A live hosted
    /// session completes without asking for credentials again.
    @discardableResult
    public func switchOrganization(_ organizationID: String) async throws -> User {
        let id = organizationID.trimmingCharacters(in: .whitespaces)
        guard !id.isEmpty else { throw OhAuthCatError.invalidConfiguration("organizationID is required") }
        return try await signIn(organizationID: id)
    }

    /// The signed-in user from the stored ID token, or nil.
    public func currentUser() throws -> User? {
        guard let id = try store.load()?.idToken else { return nil }
        return (try? JWTClaims(jwt: id))?.user
    }

    public func isSignedIn() throws -> Bool { try store.load() != nil }

    /// A valid access token, refreshing first when it is about to expire.
    public func accessToken() async throws -> String {
        guard let current = try store.load() else { throw OhAuthCatError.notSignedIn }
        if !current.isExpired(now: now()) { return current.accessToken }
        return try await refresh().accessToken
    }

    /// Refreshes now. Concurrent callers await the same request: refresh
    /// tokens rotate, and a second use of one revokes the whole session.
    @discardableResult
    public func refresh() async throws -> TokenSet {
        if let task = refreshTask { return try await task.value }
        guard let current = try store.load() else { throw OhAuthCatError.notSignedIn }
        guard let rt = current.refreshToken else { throw OhAuthCatError.notSignedIn }
        let client = tokens
        let task = Task { try await client.refresh(rt, previousIDToken: current.idToken) }
        refreshTask = task
        defer { refreshTask = nil }
        do {
            let set = try await task.value
            try store.save(set)
            return set
        } catch let OhAuthCatError.server(code, status) where code.requiresSignIn {
            try? store.clear()
            throw OhAuthCatError.server(code: code, status: status)
        }
    }

    /// The signed-in user's claims from the OIDC UserInfo endpoint, with a
    /// fresh access token (refreshed first when it is about to expire).
    /// Throws `userInfoSubjectMismatch` when the response's `sub` is not the
    /// ID token's (OIDC Core §5.3.2). An `invalid_token` answer means the
    /// session has ended: the local session is cleared, as for a failed refresh.
    public func userInfo() async throws -> UserInfo {
        let token = try await accessToken()
        guard let id = try store.load()?.idToken, let sub = (try? JWTClaims(jwt: id))?.string("sub") else {
            throw OhAuthCatError.invalidIDToken("missing")
        }
        do {
            let info = try await tokens.userInfo(accessToken: token)
            guard info.sub == sub else { throw OhAuthCatError.userInfoSubjectMismatch }
            return info
        } catch let OhAuthCatError.server(code, status) where code.requiresSignIn {
            refreshTask?.cancel()
            refreshTask = nil
            try? store.clear()
            throw OhAuthCatError.server(code: code, status: status)
        }
    }

    /// Always clears the local session. With `endSession` (the default) and
    /// an ID token, it ends the hosted login session through OIDC
    /// RP-initiated logout in the browser, which also ends its refresh
    /// tokens, and returns to `redirectURI`. In OAuth provider mode
    /// `redirectURI` must be one of the client's `post_logout_redirect_uris`. Otherwise it
    /// revokes the refresh token (RFC 7009). Failures never keep the user
    /// signed in on the device.
    public func signOut(endSession: Bool = true) async throws {
        refreshTask?.cancel()
        refreshTask = nil
        let current = try? store.load()
        try store.clear()
        if endSession, let url = logoutURL(idToken: current?.idToken) {
            _ = try? await browser.authenticate(url: url, callbackScheme: configuration.redirectURI.scheme)
            return
        }
        if let rt = current?.refreshToken {
            try? await tokens.revoke(rt, hint: "refresh_token")
        }
    }

    /// The RP-initiated logout URL for an ID token, or nil where the issuer has none.
    func logoutURL(idToken: String?) -> URL? {
        guard let idToken, let endpoint = configuration.endSessionEndpoint,
              var parts = URLComponents(url: endpoint, resolvingAgainstBaseURL: false) else { return nil }
        parts.queryItems = [
            URLQueryItem(name: "id_token_hint", value: idToken),
            URLQueryItem(name: "client_id", value: configuration.clientID),
            URLQueryItem(name: "post_logout_redirect_uri", value: configuration.redirectURI.absoluteString),
        ]
        if case .oauth = configuration.mode {
            parts.queryItems?.append(URLQueryItem(name: "state", value: Random.token()))
        }
        return parts.url
    }
}
