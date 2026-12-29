import Foundation
import XCTest
@testable import OhAuthCat

func jwt(_ claims: [String: Any], alg: String = "ES256") -> String {
    let h = Data(#"{"alg":"\#(alg)","typ":"JWT"}"#.utf8).base64URLEncoded()
    let p = (try? JSONSerialization.data(withJSONObject: claims)) ?? Data()
    return "\(h).\(p.base64URLEncoded()).c2ln"
}

final class FakeTransport: HTTPTransport, @unchecked Sendable {
    let lock = NSLock()
    var calls: [(URL, [String: String])] = []
    var handler: (URL, [String: String]) -> (Int, Data)
    var delayNanos: UInt64 = 0
    init(_ h: @escaping (URL, [String: String]) -> (Int, Data)) { handler = h }
    func postForm(_ url: URL, form: [String: String]) async throws -> (status: Int, body: Data) {
        lock.withLock { calls.append((url, form)) }
        if delayNanos > 0 { try await Task.sleep(nanoseconds: delayNanos) }
        return handler(url, form)
    }
    var count: Int { lock.withLock { calls.count } }
}

struct FakeBrowser: WebAuthenticator {
    let respond: @Sendable (URL) throws -> URL
    func authenticate(url: URL, callbackScheme: String?) async throws -> URL { try respond(url) }
}

final class OpenedURLs: @unchecked Sendable {
    private let lock = NSLock()
    private var urls: [URL] = []
    func add(_ url: URL) { lock.withLock { urls.append(url) } }
    var first: URL? { lock.withLock { urls.first } }
}

func query(_ url: URL, _ name: String) -> String? {
    URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first(where: { $0.name == name })?.value
}

let fixedNow = Date(timeIntervalSince1970: 1_800_000_000)

func config(_ mode: IssuerMode = .userManagement) throws -> Configuration {
    try Configuration(loginOrigin: URL(string: "https://login.example.com")!, clientID: "pk_test_1",
                      redirectURI: URL(string: "com.example.app:/oauth/callback")!, mode: mode)
}

func tokenBody(access: String = "at1", refresh: String? = "rt1", id: String? = nil) -> Data {
    var o: [String: Any] = ["access_token": access, "token_type": "Bearer", "expires_in": 600]
    if let refresh { o["refresh_token"] = refresh }
    if let id { o["id_token"] = id }
    return (try? JSONSerialization.data(withJSONObject: o)) ?? Data()
}

final class ConfigurationTests: XCTestCase {
    func testEndpointsPerMode() throws {
        let um = try config()
        XCTAssertEqual(um.authorizationEndpoint.absoluteString, "https://login.example.com/user_management/authorize")
        XCTAssertEqual(um.tokenEndpoint.absoluteString, "https://login.example.com/user_management/token")
        XCTAssertEqual(um.revocationEndpoint?.absoluteString, "https://login.example.com/user_management/revoke")
        XCTAssertEqual(um.endSessionEndpoint?.absoluteString, "https://login.example.com/user_management/logout")
        XCTAssertEqual(um.issuer, "https://login.example.com")
        let oa = try config(.oauth(environmentID: "env_1"))
        XCTAssertEqual(oa.issuer, "https://login.example.com/oauth/env_1")
        XCTAssertEqual(oa.revocationEndpoint?.absoluteString, "https://login.example.com/oauth/env_1/revoke")
        XCTAssertEqual(oa.endSessionEndpoint?.absoluteString, "https://login.example.com/oauth/env_1/logout")
        XCTAssertEqual(um.userInfoEndpoint?.absoluteString, "https://login.example.com/user_management/userinfo")
        XCTAssertEqual(oa.userInfoEndpoint?.absoluteString, "https://login.example.com/oauth/env_1/userinfo")
    }

    func testScopeOverrideKeepsOpenID() throws {
        let c = try Configuration(loginOrigin: URL(string: "https://login.example.com")!, clientID: "pk_test_1",
                                  redirectURI: URL(string: "com.example.app:/oauth/callback")!,
                                  scopes: ["email", " ", "offline_access", "email"])
        XCTAssertEqual(c.requestedScope, "openid email offline_access")
        XCTAssertEqual(query(AuthorizationRequest(configuration: c).url, "scope"), "openid email offline_access")
        let o = try Configuration(loginOrigin: URL(string: "https://login.example.com")!, clientID: "pk_test_1",
                                  redirectURI: URL(string: "com.example.app:/oauth/callback")!, scopes: ["profile", "openid"])
        XCTAssertEqual(o.requestedScope, "openid profile")
    }

    func testRejectsInvalidValues() {
        XCTAssertThrowsError(try Configuration(loginOrigin: URL(string: "http://login.example.com")!, clientID: "pk",
                                               redirectURI: URL(string: "app:/cb")!))
        XCTAssertThrowsError(try Configuration(loginOrigin: URL(string: "https://login.example.com")!, clientID: "  ",
                                               redirectURI: URL(string: "app:/cb")!))
        XCTAssertThrowsError(try Configuration(loginOrigin: URL(string: "https://login.example.com")!, clientID: "pk",
                                               redirectURI: URL(string: "http://evil.example.com/cb")!))
        XCTAssertThrowsError(try Configuration(loginOrigin: URL(string: "https://login.example.com")!, clientID: "pk",
                                               redirectURI: URL(string: "app:/cb#frag")!))
        XCTAssertThrowsError(try Configuration(loginOrigin: URL(string: "https://login.example.com")!, clientID: "pk",
                                               redirectURI: URL(string: "app:/cb")!, mode: .oauth(environmentID: "")))
        XCTAssertNoThrow(try Configuration(loginOrigin: URL(string: "https://login.example.com")!, clientID: "pk",
                                           redirectURI: URL(string: "http://127.0.0.1:8080/cb")!))
    }
}

final class AuthorizationTests: XCTestCase {
    func testPKCEMatchesRFC7636Vector() {
        // RFC 7636 Appendix B.
        XCTAssertEqual(PKCE.challenge(for: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        let a = PKCE(), b = PKCE()
        XCTAssertNotEqual(a.verifier, b.verifier)
        XCTAssertEqual(a.verifier.count, 43)
    }

    func testURLCarriesAllParameters() throws {
        let c = try config()
        let r = AuthorizationRequest(configuration: c, organizationID: "org_1", state: "s+1", nonce: "n1")
        XCTAssertEqual(query(r.url, "response_type"), "code")
        XCTAssertEqual(query(r.url, "client_id"), "pk_test_1")
        XCTAssertEqual(query(r.url, "code_challenge_method"), "S256")
        XCTAssertEqual(query(r.url, "code_challenge"), r.pkce.challenge)
        XCTAssertEqual(query(r.url, "state"), "s+1")
        XCTAssertEqual(query(r.url, "nonce"), "n1")
        XCTAssertEqual(query(r.url, "organization_id"), "org_1")
        XCTAssertEqual(query(r.url, "redirect_uri"), "com.example.app:/oauth/callback")
        XCTAssertEqual(query(r.url, "scope"), "openid profile email")
        let o = AuthorizationRequest(configuration: try config(.oauth(environmentID: "env_1")))
        XCTAssertEqual(query(o.url, "scope"), "openid profile email")
    }

    func testCallbackValidation() throws {
        let c = try config()
        let r = AuthorizationRequest(configuration: c, state: "st", nonce: "n")
        XCTAssertEqual(try r.code(from: URL(string: "com.example.app:/oauth/callback?code=abc&state=st")!, configuration: c), "abc")
        XCTAssertThrowsError(try r.code(from: URL(string: "com.example.app:/other?code=abc&state=st")!, configuration: c)) {
            XCTAssertEqual($0 as? OhAuthCatError, .redirectMismatch)
        }
        XCTAssertThrowsError(try r.code(from: URL(string: "evil.app:/oauth/callback?code=abc&state=st")!, configuration: c)) {
            XCTAssertEqual($0 as? OhAuthCatError, .redirectMismatch)
        }
        XCTAssertThrowsError(try r.code(from: URL(string: "com.example.app:/oauth/callback?code=abc&state=xx")!, configuration: c)) {
            XCTAssertEqual($0 as? OhAuthCatError, .stateMismatch)
        }
        XCTAssertThrowsError(try r.code(from: URL(string: "com.example.app:/oauth/callback?code=abc")!, configuration: c)) {
            XCTAssertEqual($0 as? OhAuthCatError, .stateMismatch)
        }
        XCTAssertThrowsError(try r.code(from: URL(string: "com.example.app:/oauth/callback?state=st")!, configuration: c)) {
            XCTAssertEqual($0 as? OhAuthCatError, .missingCode)
        }
        XCTAssertThrowsError(try r.code(from: URL(string: "com.example.app:/oauth/callback?state=st&error=access_denied")!,
                                        configuration: c)) {
            XCTAssertEqual($0 as? OhAuthCatError, .server(code: .accessDenied, status: 0))
        }
        XCTAssertThrowsError(try r.code(from: URL(string: "com.example.app:/oauth/callback?state=st&code=a&iss=https://evil")!,
                                        configuration: c)) {
            XCTAssertEqual($0 as? OhAuthCatError, .issuerMismatch)
        }
    }

    func testConstantTimeEqual() {
        XCTAssertTrue(constantTimeEqual("abc", "abc"))
        XCTAssertFalse(constantTimeEqual("abc", "abd"))
        XCTAssertFalse(constantTimeEqual("abc", "ab"))
        XCTAssertTrue(constantTimeEqual("", ""))
    }
}

final class IDTokenTests: XCTestCase {
    let good: [String: Any] = ["iss": "https://login.example.com", "aud": "pk_test_1", "sub": "user_1",
                               "exp": 1_800_000_600, "nonce": "n1", "email": "a@example.com", "org_id": "org_1",
                               "roles": ["admin"], "permissions": "read write"]

    func testValidates() throws {
        let c = try JWTClaims(jwt: jwt(good))
        XCTAssertNoThrow(try c.validateIDToken(issuer: "https://login.example.com", clientID: "pk_test_1", nonce: "n1", now: fixedNow))
        let u = try XCTUnwrap(c.user)
        XCTAssertEqual(u.id, "user_1")
        XCTAssertEqual(u.organizationID, "org_1")
        XCTAssertEqual(u.roles, ["admin"])
        XCTAssertEqual(u.permissions, ["read", "write"])
    }

    func testRejects() throws {
        func fails(_ change: [String: Any], _ why: String, nonce: String? = "n1") throws {
            var c = good
            change.forEach { c[$0.key] = $0.value }
            XCTAssertThrowsError(try JWTClaims(jwt: jwt(c)).validateIDToken(issuer: "https://login.example.com",
                                                                            clientID: "pk_test_1", nonce: nonce, now: fixedNow)) {
                XCTAssertEqual($0 as? OhAuthCatError, .invalidIDToken(why))
            }
        }
        try fails(["iss": "https://evil"], "iss")
        try fails(["aud": "other"], "aud")
        try fails(["aud": ["pk_test_1", "x"]], "azp")
        try fails(["exp": 1_799_999_000], "exp")
        try fails(["nonce": "n2"], "nonce")
        try fails(["sub": ""], "sub")
        XCTAssertThrowsError(try JWTClaims(jwt: "a.b"))
        XCTAssertThrowsError(try JWTClaims(jwt: "a.!!!.c"))
    }
}

final class ClientTests: XCTestCase {
    func idToken(nonce: String, org: String? = nil) -> String {
        var c: [String: Any] = ["iss": "https://login.example.com", "aud": "pk_test_1", "sub": "user_1",
                                "exp": 1_800_000_600, "nonce": nonce]
        if let org { c["org_id"] = org }
        return jwt(c)
    }

    func makeClient(store: TokenStore, transport: FakeTransport, org: String? = nil) throws -> OhAuthCatClient {
        let browser = FakeBrowser { [self] url in
            transport.handler = { _, _ in (200, tokenBody(id: self.idToken(nonce: query(url, "nonce") ?? "", org: org))) }
            return URL(string: "com.example.app:/oauth/callback?code=c1&state=\(query(url, "state") ?? "")")!
        }
        return OhAuthCatClient(configuration: try config(), browser: browser, store: store, transport: transport, now: { fixedNow })
    }

    func testSignInExchangesCodeAndStores() async throws {
        let store = InMemoryTokenStore()
        let t = FakeTransport { _, _ in (500, Data()) }
        let client = try makeClient(store: store, transport: t)
        let user = try await client.signIn()
        XCTAssertEqual(user.id, "user_1")
        XCTAssertEqual(try store.load()?.accessToken, "at1")
        let form = t.calls[0].1
        XCTAssertEqual(form["grant_type"], "authorization_code")
        XCTAssertEqual(form["code"], "c1")
        XCTAssertEqual(form["client_id"], "pk_test_1")
        XCTAssertEqual(form["code_verifier"]?.count, 43)
        let current = try await client.currentUser()
        XCTAssertEqual(current?.id, "user_1")
    }

    func testSignInRejectsWrongNonce() async throws {
        let store = InMemoryTokenStore()
        let t = FakeTransport { _, _ in (200, tokenBody(id: jwt(["iss": "https://login.example.com", "aud": "pk_test_1",
                                                                  "sub": "u", "exp": 1_800_000_600, "nonce": "other"]))) }
        let browser = FakeBrowser { url in URL(string: "com.example.app:/oauth/callback?code=c1&state=\(query(url, "state") ?? "")")! }
        let client = OhAuthCatClient(configuration: try config(), browser: browser, store: store, transport: t, now: { fixedNow })
        do { try await client.signIn(); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .invalidIDToken("nonce"))
        }
        XCTAssertNil(try store.load())
    }

    func testSwitchOrganizationChecksOrgClaim() async throws {
        let store = InMemoryTokenStore()
        let t = FakeTransport { _, _ in (500, Data()) }
        let client = try makeClient(store: store, transport: t, org: "org_other")
        let noOrganization = try makeClient(store: store, transport: t)
        for refused in [client, noOrganization] {
            do { try await refused.switchOrganization("org_1"); XCTFail("expected failure") } catch {
                XCTAssertEqual(error as? OhAuthCatError, .organizationMismatch)
            }
        }
        XCTAssertNil(try store.load())
        let user = try await makeClient(store: store, transport: t, org: "org_1").switchOrganization("org_1")
        XCTAssertEqual(user.id, "user_1")
        do { try await client.switchOrganization(" "); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .invalidConfiguration("organizationID is required"))
        }
    }

    func testRefreshIsSingleFlight() async throws {
        let store = InMemoryTokenStore(TokenSet(accessToken: "old", refreshToken: "rt0", idToken: "keep", expiresAt: 0))
        let t = FakeTransport { _, form in
            XCTAssertEqual(form["refresh_token"], "rt0")
            return (200, tokenBody(access: "at2", refresh: "rt2"))
        }
        t.delayNanos = 50_000_000
        let client = OhAuthCatClient(configuration: try config(), browser: FakeBrowser { $0 }, store: store, transport: t,
                                     now: { fixedNow })
        async let a = client.accessToken()
        async let b = client.accessToken()
        async let c = client.accessToken()
        let got = try await [a, b, c]
        XCTAssertEqual(got, ["at2", "at2", "at2"])
        XCTAssertEqual(t.count, 1)
        XCTAssertEqual(try store.load()?.refreshToken, "rt2")
        XCTAssertEqual(try store.load()?.idToken, "keep")
    }

    func testValidTokenSkipsRefresh() async throws {
        let store = InMemoryTokenStore(TokenSet(accessToken: "live", refreshToken: "rt", idToken: nil, expiresAt: 1_800_000_500))
        let t = FakeTransport { _, _ in (500, Data()) }
        let client = OhAuthCatClient(configuration: try config(), browser: FakeBrowser { $0 }, store: store, transport: t, now: { fixedNow })
        let token = try await client.accessToken()
        XCTAssertEqual(token, "live")
        XCTAssertEqual(t.count, 0)
    }

    func testRefreshReuseClearsSession() async throws {
        let store = InMemoryTokenStore(TokenSet(accessToken: "old", refreshToken: "rt0", idToken: nil, expiresAt: 0))
        let t = FakeTransport { _, _ in (400, Data(#"{"error":"invalid_grant"}"#.utf8)) }
        let client = OhAuthCatClient(configuration: try config(), browser: FakeBrowser { $0 }, store: store, transport: t, now: { fixedNow })
        do { _ = try await client.accessToken(); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .server(code: .invalidGrant, status: 400))
        }
        XCTAssertNil(try store.load())
    }

    func testUnauthorizedClientOnRefreshClearsSession() async throws {
        let store = InMemoryTokenStore(TokenSet(accessToken: "old", refreshToken: "rt0", idToken: nil, expiresAt: 0))
        let t = FakeTransport { _, _ in
            (400, Data(#"{"error":"unauthorized_client","error_description":"client is not registered for the refresh_token grant"}"#.utf8))
        }
        let client = OhAuthCatClient(configuration: try config(), browser: FakeBrowser { $0 }, store: store, transport: t, now: { fixedNow })
        do { _ = try await client.accessToken(); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .server(code: .unauthorizedClient, status: 400))
        }
        XCTAssertNil(try store.load())
    }

    func testRS256IDTokenDecodes() throws {
        let token = jwt(["iss": "https://login.example.com", "aud": "pk_test_1", "sub": "user_1",
                         "exp": 1_800_000_600, "nonce": "n1"], alg: "RS256")
        let claims = try JWTClaims(jwt: token)
        XCTAssertNoThrow(try claims.validateIDToken(issuer: "https://login.example.com", clientID: "pk_test_1",
                                                    nonce: "n1", now: Date(timeIntervalSince1970: 1_800_000_000)))
        XCTAssertEqual(claims.user?.id, "user_1")
    }

    func testTransientRefreshErrorKeepsSession() async throws {
        let store = InMemoryTokenStore(TokenSet(accessToken: "old", refreshToken: "rt0", idToken: nil, expiresAt: 0))
        let t = FakeTransport { _, _ in (503, Data()) }
        let client = OhAuthCatClient(configuration: try config(), browser: FakeBrowser { $0 }, store: store, transport: t, now: { fixedNow })
        do { _ = try await client.refresh(); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .server(code: .serverError, status: 503))
        }
        XCTAssertNotNil(try store.load())
    }

    func testNotSignedIn() async throws {
        let client = OhAuthCatClient(configuration: try config(), browser: FakeBrowser { $0 }, store: InMemoryTokenStore(),
                                     transport: FakeTransport { _, _ in (500, Data()) }, now: { fixedNow })
        do { _ = try await client.accessToken(); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .notSignedIn)
        }
    }

    func testSignOutRevokesInOAuthModeAndClears() async throws {
        let store = InMemoryTokenStore(TokenSet(accessToken: "a", refreshToken: "rt9", idToken: nil, expiresAt: 0))
        let t = FakeTransport { _, _ in (200, Data()) }
        let client = OhAuthCatClient(configuration: try config(.oauth(environmentID: "env_1")), browser: FakeBrowser { $0 },
                                     store: store, transport: t, now: { fixedNow })
        try await client.signOut()
        XCTAssertNil(try store.load())
        XCTAssertEqual(t.calls.first?.0.absoluteString, "https://login.example.com/oauth/env_1/revoke")
        XCTAssertEqual(t.calls.first?.1["token"], "rt9")
    }

    func testSignOutEndsHostedSessionInBrowser() async throws {
        let store = InMemoryTokenStore(TokenSet(accessToken: "a", refreshToken: "rt9", idToken: "id.jwt.sig", expiresAt: 0))
        let t = FakeTransport { _, _ in (200, Data()) }
        let opened = OpenedURLs()
        let client = OhAuthCatClient(configuration: try config(), browser: FakeBrowser { url in opened.add(url); return url },
                                     store: store, transport: t, now: { fixedNow })
        try await client.signOut()
        XCTAssertNil(try store.load())
        XCTAssertEqual(t.count, 0)
        let url = try XCTUnwrap(opened.first)
        XCTAssertEqual(url.path, "/user_management/logout")
        XCTAssertEqual(query(url, "id_token_hint"), "id.jwt.sig")
        XCTAssertEqual(query(url, "client_id"), try config().clientID)
        XCTAssertEqual(query(url, "post_logout_redirect_uri"), try config().redirectURI.absoluteString)
    }

    func testSignOutEndsConnectedAppSessionWithState() async throws {
        let store = InMemoryTokenStore(TokenSet(accessToken: "a", refreshToken: "rt9", idToken: "id.jwt.sig", expiresAt: 0))
        let t = FakeTransport { _, _ in (200, Data()) }
        let opened = OpenedURLs()
        let client = OhAuthCatClient(configuration: try config(.oauth(environmentID: "env_1")),
                                     browser: FakeBrowser { url in opened.add(url); return url },
                                     store: store, transport: t, now: { fixedNow })
        try await client.signOut()
        XCTAssertNil(try store.load())
        XCTAssertEqual(t.count, 0)
        let url = try XCTUnwrap(opened.first)
        XCTAssertEqual(url.path, "/oauth/env_1/logout")
        XCTAssertEqual(query(url, "id_token_hint"), "id.jwt.sig")
        XCTAssertEqual(query(url, "post_logout_redirect_uri"), try config().redirectURI.absoluteString)
        XCTAssertFalse((query(url, "state") ?? "").isEmpty)
        let userManagement = OhAuthCatClient(configuration: try config(), browser: FakeBrowser { $0 },
                                             store: InMemoryTokenStore(), transport: t, now: { fixedNow })
        let plainURL = await userManagement.logoutURL(idToken: "id")
        let plain = try XCTUnwrap(plainURL)
        XCTAssertNil(query(plain, "state"))
    }

    func testSignOutKeepsHostedSessionWhenAskedAndRevokes() async throws {
        let store = InMemoryTokenStore(TokenSet(accessToken: "a", refreshToken: "rt9", idToken: "id.jwt.sig", expiresAt: 0))
        let t = FakeTransport { _, _ in (200, Data()) }
        let client = OhAuthCatClient(configuration: try config(), browser: FakeBrowser { _ in throw OhAuthCatError.cancelled },
                                     store: store, transport: t, now: { fixedNow })
        try await client.signOut(endSession: false)
        XCTAssertNil(try store.load())
        XCTAssertEqual(t.calls.first?.0.absoluteString, "https://login.example.com/user_management/revoke")
    }

    func testSignOutClearsWhenLogoutBrowserCancelled() async throws {
        let store = InMemoryTokenStore(TokenSet(accessToken: "a", refreshToken: "rt9", idToken: "id.jwt.sig", expiresAt: 0))
        let client = OhAuthCatClient(configuration: try config(), browser: FakeBrowser { _ in throw OhAuthCatError.cancelled },
                                     store: store, transport: FakeTransport { _, _ in (500, Data()) }, now: { fixedNow })
        try await client.signOut()
        XCTAssertNil(try store.load())
    }

    func testSignInSilentlySendsPromptNone() async throws {
        let opened = OpenedURLs()
        let client = OhAuthCatClient(configuration: try config(), browser: FakeBrowser { url in
            opened.add(url)
            throw OhAuthCatError.cancelled
        }, store: InMemoryTokenStore(), transport: FakeTransport { _, _ in (500, Data()) }, now: { fixedNow })
        do { try await client.signInSilently(); XCTFail("expected failure") } catch {}
        XCTAssertEqual(opened.first.flatMap { query($0, "prompt") }, "none")
    }

    func testSignOutClearsEvenWhenRevocationFails() async throws {
        let store = InMemoryTokenStore(TokenSet(accessToken: "a", refreshToken: "rt9", idToken: nil, expiresAt: 0))
        let t = FakeTransport { _, _ in (500, Data()) }
        let client = OhAuthCatClient(configuration: try config(.oauth(environmentID: "env_1")), browser: FakeBrowser { $0 },
                                     store: store, transport: t, now: { fixedNow })
        try await client.signOut()
        XCTAssertNil(try store.load())
    }

    func testCancelledBrowserSurfaces() async throws {
        let client = OhAuthCatClient(configuration: try config(), browser: FakeBrowser { _ in throw OhAuthCatError.cancelled },
                                     store: InMemoryTokenStore(), transport: FakeTransport { _, _ in (500, Data()) }, now: { fixedNow })
        do { try await client.signIn(); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .cancelled)
        }
    }
}

final class UserInfoTests: XCTestCase {
    let idToken = jwt(["iss": "https://login.example.com", "aud": "pk_test_1", "sub": "user_1", "exp": 1_800_000_600])

    func client(_ t: FakeTransport, _ store: TokenStore) throws -> OhAuthCatClient {
        let c = try Configuration(loginOrigin: URL(string: "https://login.example.com")!, clientID: "pk_test_1",
                                  redirectURI: URL(string: "com.example.app:/oauth/callback")!, maxRetries: 0)
        return OhAuthCatClient(configuration: c, browser: FakeBrowser { $0 }, store: store, transport: t, now: { fixedNow })
    }

    func signedIn(expiresAt: TimeInterval = 1_800_000_500) -> InMemoryTokenStore {
        InMemoryTokenStore(TokenSet(accessToken: "at1", refreshToken: "rt1", idToken: idToken, expiresAt: expiresAt))
    }

    func testHappyPath() async throws {
        let t = FakeTransport { _, _ in
            (200, Data(#"{"sub":"user_1","email":"a@example.com","email_verified":true,"name":"A B","given_name":"A","family_name":"B"}"#.utf8))
        }
        let info = try await client(t, signedIn()).userInfo()
        XCTAssertEqual(info, UserInfo(sub: "user_1", email: "a@example.com", emailVerified: true, name: "A B",
                                      givenName: "A", familyName: "B"))
        XCTAssertEqual(t.calls[0].0.absoluteString, "https://login.example.com/user_management/userinfo")
        XCTAssertEqual(t.calls[0].1["access_token"], "at1")
    }

    func testRefreshesExpiredTokenFirst() async throws {
        let t = FakeTransport { url, form in
            if url.path.hasSuffix("/token") { return (200, tokenBody(access: "at2", refresh: "rt2")) }
            XCTAssertEqual(form["access_token"], "at2")
            return (200, Data(#"{"sub":"user_1"}"#.utf8))
        }
        let info = try await client(t, signedIn(expiresAt: 0)).userInfo()
        XCTAssertEqual(info.sub, "user_1")
        XCTAssertNil(info.email)
        XCTAssertEqual(t.count, 2)
    }

    func testSubjectMismatchFails() async throws {
        let store = signedIn()
        let t = FakeTransport { _, _ in (200, Data(#"{"sub":"user_2"}"#.utf8)) }
        do { _ = try await client(t, store).userInfo(); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .userInfoSubjectMismatch)
        }
        XCTAssertNotNil(try store.load())
    }

    func testMissingSubIsInvalidResponse() async throws {
        let t = FakeTransport { _, _ in (200, Data(#"{"email":"a@example.com"}"#.utf8)) }
        do { _ = try await client(t, signedIn()).userInfo(); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .invalidResponse)
        }
    }

    func testInvalidTokenEndsSession() async throws {
        let store = signedIn()
        let t = FakeTransport { _, _ in (401, Data(#"{"error":"invalid_token"}"#.utf8)) }
        do { _ = try await client(t, store).userInfo(); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .server(code: .invalidToken, status: 401))
        }
        XCTAssertNil(try store.load())
    }

    func testNetworkErrorKeepsSession() async throws {
        final class Failing: HTTPTransport, @unchecked Sendable {
            func postForm(_ url: URL, form: [String: String]) async throws -> (status: Int, body: Data) {
                throw OhAuthCatError.network("offline")
            }
        }
        let store = signedIn()
        let cfg = try Configuration(loginOrigin: URL(string: "https://login.example.com")!, clientID: "pk_test_1",
                                    redirectURI: URL(string: "com.example.app:/oauth/callback")!, maxRetries: 0)
        let failing = OhAuthCatClient(configuration: cfg, browser: FakeBrowser { $0 }, store: store, transport: Failing(),
                                      now: { fixedNow })
        do { _ = try await failing.userInfo(); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .network("offline"))
        }
        XCTAssertNotNil(try store.load())
    }

    func testNotSignedIn() async throws {
        let t = FakeTransport { _, _ in (500, Data()) }
        do { _ = try await client(t, InMemoryTokenStore()).userInfo(); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .notSignedIn)
        }
        XCTAssertEqual(t.count, 0)
    }
}

final class TokenEndpointTests: XCTestCase {
    func testErrorParsing() {
        XCTAssertEqual(TokenClient.error(status: 400, body: Data(#"{"error":"refresh_token_reused"}"#.utf8)),
                       .server(code: .refreshTokenReused, status: 400))
        XCTAssertEqual(TokenClient.error(status: 403, body: Data(#"{"error":{"code":"sign_in_blocked"}}"#.utf8)),
                       .server(code: .signInBlocked, status: 403))
        XCTAssertEqual(TokenClient.error(status: 502, body: Data("x".utf8)), .server(code: .serverError, status: 502))
        XCTAssertTrue(ErrorCode.refreshTokenReused.requiresSignIn)
        XCTAssertTrue(ErrorCode.unauthorizedClient.requiresSignIn)
        XCTAssertFalse(ErrorCode.invalidScope.requiresSignIn)
        XCTAssertFalse(ErrorCode.rateLimited.requiresSignIn)
    }

    func testRejectsMalformedTokenResponse() async throws {
        let t = FakeTransport { _, _ in (200, Data(#"{"access_token":"a","token_type":"mac"}"#.utf8)) }
        let tc = TokenClient(configuration: try config(), transport: t, now: { fixedNow })
        do { _ = try await tc.exchange(code: "c", verifier: "v"); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .invalidResponse)
        }
    }

    func testFormEncoding() {
        XCTAssertEqual(formEncode(["b": "a b+c", "a": "x/y"]), "a=x%2Fy&b=a%20b%2Bc")
        XCTAssertEqual(formRequestHeaders["User-Agent"], "ohauthcat-sdk-swift/\(ohAuthCatSDKVersion)")
    }
}

final class NewerServerTests: XCTestCase {
    private let added: [String: Any] = ["zz_new": ["nested": [["zz_new": true]]]]

    private func json(_ parts: [String: Any]...) -> Data {
        let whole = parts.reduce(into: [String: Any]()) { $0.merge($1) { _, new in new } }
        return (try? JSONSerialization.data(withJSONObject: whole)) ?? Data()
    }

    /// A client whose next sign-in gets this answer.
    private func client(claims: [String: Any] = [:], body: [String: Any] = [:],
                        store: InMemoryTokenStore = InMemoryTokenStore(),
                        transport: FakeTransport = FakeTransport { _, _ in (500, Data()) }) throws -> OhAuthCatClient {
        let added = self.added
        let browser = FakeBrowser { url in
            let base: [String: Any] = ["iss": "https://login.example.com", "aud": "pk_test_1", "sub": "user_1",
                                       "exp": 1_800_000_600, "nonce": query(url, "nonce") ?? ""]
            let id = jwt(base.merging(added) { $1 }.merging(claims) { $1 })
            let answer: [String: Any] = ["access_token": "at1", "token_type": "Bearer", "expires_in": 600,
                                         "refresh_token": "rt1", "id_token": id]
            let data = try JSONSerialization.data(withJSONObject: answer.merging(added) { $1 }.merging(body) { $1 })
            transport.handler = { _, _ in (200, data) }
            return URL(string: "com.example.app:/oauth/callback?code=c1&zz_new=1&state=\(query(url, "state") ?? "")")!
        }
        return OhAuthCatClient(configuration: try config(), browser: browser, store: store, transport: transport,
                               now: { fixedNow })
    }

    func testSignsInAndKeepsUnknownRoles() async throws {
        let c = try client(claims: ["role": "zz_new_role", "roles": ["admin", "zz_new_role"], "permissions": ["zz:new"]])
        let user = try await c.signIn()
        XCTAssertEqual(user.id, "user_1")
        XCTAssertEqual(user.role, "zz_new_role")
        XCTAssertEqual(user.roles, ["admin", "zz_new_role"])
        XCTAssertEqual(user.permissions, ["zz:new"])
    }

    func testReadsUserInfoWithUnknownClaims() async throws {
        let t = FakeTransport { _, _ in (500, Data()) }
        let c = try client(transport: t)
        _ = try await c.signIn()
        let info = json(["sub": "user_1"], added)
        t.handler = { _, _ in (200, info) }
        let got = try await c.userInfo()
        XCTAssertEqual(got.sub, "user_1")
    }

    func testStillRefusesIncompleteTokensAndWrongClaims() async throws {
        let bodies: [[String: Any]] = [["access_token": NSNull()], ["access_token": 7], ["token_type": "zz_new"],
                                       ["token_type": NSNull()]]
        for body in bodies {
            do { _ = try await client(body: body).signIn(); XCTFail("accepted \(body)") } catch {
                XCTAssertEqual(error as? OhAuthCatError, .invalidResponse)
            }
        }
        let claims: [(String, Any)] = [("iss", "https://other.example.com"), ("aud", "pk_other"), ("exp", 1_700_000_000),
                                       ("exp", NSNull()), ("nonce", "other"), ("sub", NSNull())]
        for (name, value) in claims {
            do { _ = try await client(claims: [name: value]).signIn(); XCTFail("accepted \(name)") } catch {
                XCTAssertEqual(error as? OhAuthCatError, .invalidIDToken(name))
            }
        }
    }

    func testKeepsUnknownErrorCodeAndSession() async throws {
        for body in [json(["error": "zz_new_code"], added),
                     json(["error": ["code": "zz_new_code", "type": "zz_new_type", "zz_new": [1]]], added)] {
            let store = InMemoryTokenStore()
            let t = FakeTransport { _, _ in (500, Data()) }
            let c = try client(store: store, transport: t)
            _ = try await c.signIn()
            t.handler = { _, _ in (400, body) }
            do { _ = try await c.refresh(); XCTFail("expected failure") } catch {
                XCTAssertEqual(error as? OhAuthCatError, .server(code: ErrorCode(rawValue: "zz_new_code"), status: 400))
            }
            XCTAssertFalse(ErrorCode(rawValue: "zz_new_code").requiresSignIn)
            XCTAssertNotNil(try store.load())
        }
    }

    func testReadsPasskeyOptionsWithUnknownFields() throws {
        let options = json(["public_key": ["challenge": "AQID", "rpId": "x.com", "userVerification": "zz_new",
                                           "zz_new": ["nested": [1]]]], added)
        XCTAssertEqual(try PasskeyRequestOptions(json: options).relyingPartyID, "x.com")
        XCTAssertThrowsError(try PasskeyRequestOptions(json: json(added)))
    }
}

final class PasskeyTests: XCTestCase {
    struct Backend: PasskeyBackend {
        let reg: Data, asrt: Data
        func registrationOptions() async throws -> Data { reg }
        func finishRegistration(credential: Data) async throws {}
        func assertionOptions() async throws -> Data { asrt }
        func finishAssertion(credential: Data) async throws -> TokenSet {
            TokenSet(accessToken: String(decoding: credential, as: UTF8.self), refreshToken: nil, idToken: nil, expiresAt: 1)
        }
    }
    struct Auth: PasskeyAuthenticator {
        func register(_ o: PasskeyRequestOptions) async throws -> Data { Data("r".utf8) }
        func assert(_ o: PasskeyRequestOptions) async throws -> Data { Data("a-\(o.relyingPartyID)".utf8) }
    }

    func testParsesOptions() throws {
        let o = try PasskeyRequestOptions(json: Data(#"{"publicKey":{"challenge":"AQID","rp":{"id":"login.example.com"},"user":{"id":"BAU","name":"a@example.com"}}}"#.utf8))
        XCTAssertEqual(o.challenge, Data([1, 2, 3]))
        XCTAssertEqual(o.relyingPartyID, "login.example.com")
        XCTAssertEqual(o.userID, Data([4, 5]))
        let a = try PasskeyRequestOptions(json: Data(#"{"challenge":"AQID","rpId":"login.example.com"}"#.utf8))
        XCTAssertNil(a.userID)
        let api = try PasskeyRequestOptions(json: Data(#"{"public_key":{"challenge":"AQID","rpId":"signin.example.com"}}"#.utf8))
        XCTAssertEqual(api.relyingPartyID, "signin.example.com")
        XCTAssertThrowsError(try PasskeyRequestOptions(json: Data(#"{"challenge":"","rpId":"x"}"#.utf8)))
        XCTAssertThrowsError(try PasskeyRequestOptions(json: Data(#"{"challenge":"AQID"}"#.utf8)))
        XCTAssertThrowsError(try PasskeyRequestOptions(json: Data("[]".utf8)))
    }

    func testCeremoniesRunThroughSeam() async throws {
        let p = Passkeys(backend: Backend(reg: Data(#"{"challenge":"AQID","rp":{"id":"x.com"},"user":{"id":"AQ"}}"#.utf8),
                                          asrt: Data(#"{"challenge":"AQID","rpId":"x.com"}"#.utf8)), authenticator: Auth())
        try await p.register()
        let t = try await p.signIn()
        XCTAssertEqual(t.accessToken, "a-x.com")
        let noUser = Passkeys(backend: Backend(reg: Data(#"{"challenge":"AQID","rpId":"x.com"}"#.utf8), asrt: Data()),
                              authenticator: Auth())
        do { try await noUser.register(); XCTFail("expected failure") } catch {
            XCTAssertEqual(error as? OhAuthCatError, .invalidResponse)
        }
    }

    func testResponseJSON() throws {
        let d = try PasskeyJSON.assertion(id: Data([1]), clientData: Data([2]), authenticatorData: Data([3]), signature: Data([4]),
                                          userHandle: nil)
        XCTAssertEqual(String(decoding: d, as: UTF8.self),
                       #"{"id":"AQ","rawId":"AQ","response":{"authenticatorData":"Aw","clientDataJSON":"Ag","signature":"BA"},"type":"public-key"}"#)
        XCTAssertThrowsError(try PasskeyJSON.registration(id: Data([1]), clientData: Data(), attestation: nil))
    }
}

final class NativeBridgeTests: XCTestCase {
    struct Auth: PasskeyAuthenticator {
        func register(_ o: PasskeyRequestOptions) async throws -> Data { Data("r-\(o.relyingPartyID)".utf8) }
        func assert(_ o: PasskeyRequestOptions) async throws -> Data { Data("a-\(o.relyingPartyID)".utf8) }
    }

    func bridge(passkeys: PasskeyAuthenticator? = nil,
                browser: @escaping @Sendable (URL) throws -> URL = { URL(string: $0.absoluteString + "#back")! }) -> NativeBridge {
        NativeBridge(store: InMemoryKeyedStore(), browser: FakeBrowser(respond: browser), passkeys: passkeys)
    }

    func testRandomBytes() throws {
        let b = bridge()
        XCTAssertEqual(Data(base64URLEncoded: try b.randomBytesBase64(32))?.count, 32)
        XCTAssertNotEqual(try b.randomBytesBase64(16), try b.randomBytesBase64(16))
        for n in [0, -1, 1025] { XCTAssertThrowsError(try b.randomBytesBase64(n)) }
    }

    func testSecureStorage() throws {
        let b = bridge()
        XCTAssertNil(try b.secureGet("ohauthcat.session.v1"))
        try b.secureSet("ohauthcat.session.v1", "v")
        XCTAssertEqual(try b.secureGet("ohauthcat.session.v1"), "v")
        try b.secureRemove("ohauthcat.session.v1")
        XCTAssertNil(try b.secureGet("ohauthcat.session.v1"))
        for k in ["", "a/b", "é", String(repeating: "x", count: 129)] { XCTAssertThrowsError(try b.secureGet(k)) }
        XCTAssertThrowsError(try b.secureSet("k", String(repeating: "x", count: NativeBridge.maxValue + 1)))
    }

    func testAuthSession() async throws {
        let b = bridge()
        let got = try await b.openAuthSession(url: "https://login.example.com/a", redirectURI: "app:/cb")
        XCTAssertEqual(got, "https://login.example.com/a#back")
        for (u, r) in [("http://evil.com/a", "app:/cb"), ("javascript:alert(1)", "app:/cb"), ("https://x.com/a", "")] {
            do { _ = try await b.openAuthSession(url: u, redirectURI: r); XCTFail(u) } catch {
                XCTAssertEqual(NativeBridge.code(of: error), "configuration_invalid")
            }
        }
        let c = bridge(browser: { _ in throw OhAuthCatError.cancelled })
        do { _ = try await c.openAuthSession(url: "https://x.com", redirectURI: "app:/cb"); XCTFail() } catch {
            XCTAssertEqual(NativeBridge.code(of: error), "cancelled")
        }
    }

    func testPasskeys() async throws {
        do { _ = try await bridge().passkeyAssert("{}"); XCTFail() } catch {
            XCTAssertEqual(NativeBridge.code(of: error), "passkey_unavailable")
        }
        let b = bridge(passkeys: Auth())
        XCTAssertTrue(b.hasPasskeys)
        let a = try await b.passkeyAssert(#"{"challenge":"AQID","rpId":"x.com"}"#)
        XCTAssertEqual(a, "a-x.com")
        do { _ = try await b.passkeyRegister(#"{"challenge":"AQID"}"#); XCTFail() } catch {
            XCTAssertEqual(NativeBridge.code(of: error), "response_invalid")
        }
        XCTAssertEqual(NativeBridge.code(of: OhAuthCatError.network("x")), "transport_error")
        XCTAssertEqual(NativeBridge.code(of: OhAuthCatError.signInInProgress), "sign_in_in_progress")
        XCTAssertEqual(NativeBridge.code(of: NSError(domain: "x", code: 1)), "native_error")
    }

    func testTextNeverHoldsASecret() {
        let hidden = "hidden-value"
        let values: [Any] = [
            TokenSet(accessToken: hidden, refreshToken: hidden, idToken: hidden, expiresAt: 1),
            HTTPFormResponse(status: 200, body: Data(hidden.utf8)),
            PKCE(verifier: hidden),
        ]
        for value in values + [values] {
            var dumped = ""
            dump(value, to: &dumped)
            for text in ["\(value)", String(reflecting: value), dumped] {
                XCTAssertFalse(text.contains(hidden), text)
                XCTAssertFalse(text.contains("12 bytes"), text)
            }
        }
    }
}
