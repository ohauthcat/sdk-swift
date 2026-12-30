import OhAuthCat
import XCTest

/// Runs every public call of the SDK against a real OhAuthCat environment on
/// the developer's computer, with the system's own Keychain and network. The
/// test lab at OHAUTHCAT_LAB (TEST_RUNNER_OHAUTHCAT_LAB for xcodebuild) plays
/// the person at the browser, the app's backend and a bad network; without it
/// these tests are skipped.
final class LiveTests: XCTestCase {
    private var lab: Lab!
    private var settings: [String: String] = [:]
    private var session = URLSession.shared

    override func setUp() async throws {
        guard let address = ProcessInfo.processInfo.environment["OHAUTHCAT_LAB"], let url = URL(string: address) else {
            throw XCTSkip("no test lab")
        }
        lab = Lab(origin: url)
        settings = try await lab.call("/settings").compactMapValues { $0 as? String }
        if let certificate = settings["certificate"].flatMap({ Data(base64Encoded: $0) }) {
            session = URLSession(configuration: .ephemeral, delegate: LabTrust(certificate: certificate), delegateQueue: nil)
        }
        _ = try await lab.call("/browser/forget")
        _ = try await lab.call("/network", ["state": "ok"])
        try KeychainTokenStore(service: "live-tests").clear()
    }

    private func configuration(oauth: Bool = false, scopes: [String] = ["openid", "profile", "email"]) throws -> Configuration {
        try Configuration(
            loginOrigin: XCTUnwrap(URL(string: settings["loginOrigin"] ?? "")),
            clientID: settings[oauth ? "oauthClientId" : "clientId"] ?? "",
            redirectURI: XCTUnwrap(URL(string: settings[oauth ? "oauthRedirectUri" : "redirectUri"] ?? "")),
            mode: oauth ? .oauth(environmentID: settings["environmentId"] ?? "") : .userManagement,
            scopes: scopes)
    }

    private func client(_ person: Person?, oauth: Bool = false, organization: String? = nil,
                        now: @escaping @Sendable () -> Date = { Date() }) throws -> (OhAuthCatClient, LabBrowser) {
        let configuration = try configuration(oauth: oauth)
        let browser = LabBrowser(lab: lab, redirect: configuration.redirectURI.absoluteString, email: person?.email, organization: organization)
        return (OhAuthCatClient(configuration: configuration, browser: browser, store: KeychainTokenStore(service: "live-tests"),
                                transport: URLSessionTransport(session: session), now: now), browser)
    }

    private func code(_ work: () async throws -> some Any) async -> String {
        do { _ = try await work(); return "no error" }
        catch let OhAuthCatError.server(code, _) { return code.rawValue }
        catch let e as OhAuthCatError { return String(describing: e) }
        catch { return "other: \(error)" }
    }

    func testSignInReadsTheUserAndKeepsTheSession() async throws {
        let ada = try await lab.person("Ada")
        let (client, _) = try client(ada)
        var signedIn = try await client.isSignedIn()
        XCTAssertFalse(signedIn)
        let nobody = try await client.currentUser()
        XCTAssertNil(nobody)
        let refused = await code { try await client.accessToken() }
        XCTAssertEqual(refused, "notSignedIn")

        let user = try await client.signIn()
        XCTAssertEqual(user.id, ada.id)
        XCTAssertEqual(user.email, ada.email)
        XCTAssertEqual(user.emailVerified, true)
        XCTAssertEqual(user.name, "Ada Lovelace")
        XCTAssertNil(user.organizationID)
        XCTAssertNotNil(user.sessionID)
        let info = try await client.userInfo()
        XCTAssertEqual(info, UserInfo(sub: ada.id, email: ada.email, emailVerified: true, name: "Ada Lovelace", givenName: "Ada", familyName: "Lovelace"))

        // A new client, as after a restart of the app, reads the Keychain.
        let (again, _) = try self.client(nil)
        signedIn = try await again.isSignedIn()
        XCTAssertTrue(signedIn)
        let restored = try await again.currentUser()
        XCTAssertEqual(restored, user)
        let first = try await client.accessToken()
        let second = try await again.accessToken()
        XCTAssertEqual(first, second)
        XCTAssertEqual(first.split(separator: ".").count, 3)
    }

    func testRefreshIsSharedAndRunsWhenTheTokenIsOld() async throws {
        let ada = try await lab.person("Ada")
        let (client, _) = try client(ada)
        try await client.signIn()
        let before = try await client.accessToken()
        async let a = client.refresh()
        async let b = client.refresh()
        async let c = client.refresh()
        let all = try await [a, b, c]
        XCTAssertEqual(Set(all.map(\.accessToken)).count, 1)
        XCTAssertNotEqual(all[0].accessToken, before)
        XCTAssertFalse(String(describing: all[0]).contains(all[0].accessToken))
        // Twenty minutes later the stored token has expired.
        let (later, _) = try self.client(ada, now: { Date().addingTimeInterval(1200) })
        let fresh = try await later.accessToken()
        XCTAssertNotEqual(fresh, all[0].accessToken)
    }

    func testOrganizations() async throws {
        let mia = try await lab.person("Mia", organizations: ["Acme", "Globex"])
        let (client, _) = try client(mia, organization: "Acme")
        let chosen = try await client.signIn()
        XCTAssertEqual(chosen.organizationID, mia.organizations["Acme"])
        XCTAssertEqual(chosen.role, "member")
        let switched = try await client.switchOrganization(XCTUnwrap(mia.organizations["Globex"]))
        XCTAssertEqual(switched.organizationID, mia.organizations["Globex"])
        let current = try await client.currentUser()
        XCTAssertEqual(current?.organizationID, mia.organizations["Globex"])

        // Somebody else's organization is refused and the session stays.
        let other = try await lab.person("Eve", organizations: ["Foreign"])
        let foreign = await code { try await client.switchOrganization(other.organizations["Foreign"] ?? "") }
        XCTAssertEqual(foreign, "access_denied")
        let kept = try await client.currentUser()
        XCTAssertEqual(kept?.organizationID, mia.organizations["Globex"])
        let empty = await code { try await client.switchOrganization("  ") }
        XCTAssertTrue(empty.hasPrefix("invalidConfiguration"), empty)
    }

    func testSilentSignInAndBothSignOuts() async throws {
        let ada = try await lab.person("Ada")
        let (client, _) = try client(ada)
        var refused = await code { try await client.signInSilently() }
        XCTAssertEqual(refused, "login_required")
        try await client.signIn()

        // Out of this app only: the browser's session signs in again silently.
        try await client.signOut(endSession: false)
        var signedIn = try await client.isSignedIn()
        XCTAssertFalse(signedIn)
        let user = try await client.signInSilently()
        XCTAssertEqual(user.id, ada.id)

        // Out everywhere.
        try await client.signOut()
        signedIn = try await client.isSignedIn()
        XCTAssertFalse(signedIn)
        refused = await code { try await client.signInSilently() }
        XCTAssertEqual(refused, "login_required")
        // Signing out twice is harmless.
        try await client.signOut()
    }

    func testCancelledAndForgedSignIns() async throws {
        let ada = try await lab.person("Ada")
        let (cancelled, _) = try client(nil)
        let closed = await code { try await cancelled.signIn() }
        XCTAssertEqual(closed, "cancelled")

        let (client, browser) = try client(ada)
        let changes: [(String, String, String)] = [
            ("state", "forged", "stateMismatch"), ("iss", "https://evil.example", "issuerMismatch"), ("code", "forged", "invalid_grant"),
        ]
        for (name, value, expected) in changes {
            browser.change { parts in
                parts.queryItems = parts.queryItems?.map { $0.name == name ? URLQueryItem(name: name, value: value) : $0 }
            }
            let got = await code { try await client.signIn() }
            XCTAssertEqual(got, expected, name)
        }
        browser.change { parts in parts.path = "/elsewhere" }
        let elsewhere = await code { try await client.signIn() }
        XCTAssertEqual(elsewhere, "redirectMismatch")
        browser.change { parts in parts.queryItems?.removeAll { $0.name == "code" } }
        let missing = await code { try await client.signIn() }
        XCTAssertEqual(missing, "missingCode")
        let signedIn = try await client.isSignedIn()
        XCTAssertFalse(signedIn)

        // Two at once: the second is refused, the first finishes.
        browser.change(nil)
        _ = try await lab.call("/browser/forget")
        async let first = client.signIn()
        try await Task.sleep(nanoseconds: 100_000_000)
        let second = await code { try await client.signIn() }
        XCTAssertEqual(second, "signInInProgress")
        let user = try await first
        XCTAssertEqual(user.id, ada.id)
    }

    func testBadNetworkKeepsTheSessionAndADeletedUserEndsIt() async throws {
        let ada = try await lab.person("Ada")
        let (client, _) = try client(ada)
        try await client.signIn()
        for state in ["drop", "unavailable"] {
            _ = try await lab.call("/network", ["state": state])
            let failed = await code { try await client.refresh() }
            XCTAssertNotEqual(failed, "no error")
            let signedIn = try await client.isSignedIn()
            XCTAssertTrue(signedIn, "\(state): \(failed)")
        }
        // Signing out without a network still clears the device.
        _ = try await lab.call("/network", ["state": "ok"])
        try await client.refresh()
        _ = try await lab.call("/people/delete", ["id": ada.id])
        var ended = ""
        for _ in 0..<20 where ended.isEmpty {
            let got = await code { try await client.refresh() }
            if got != "no error" { ended = got } else { try await Task.sleep(nanoseconds: 500_000_000) }
        }
        XCTAssertEqual(ended, "invalid_grant")
        let signedIn = try await client.isSignedIn()
        XCTAssertFalse(signedIn)
    }

    func testSignOutWithoutANetworkClearsTheDevice() async throws {
        let ada = try await lab.person("Ada")
        let (client, _) = try client(ada)
        try await client.signIn()
        _ = try await lab.call("/network", ["state": "drop"])
        try await client.signOut(endSession: false)
        let signedIn = try await client.isSignedIn()
        XCTAssertFalse(signedIn)
    }

    func testOAuthProviderMode() async throws {
        let ada = try await lab.person("Ada")
        let (client, _) = try client(ada, oauth: true)
        let user = try await client.signIn()
        XCTAssertEqual(user.id, ada.id)
        let info = try await client.userInfo()
        XCTAssertEqual(info.sub, ada.id)
        XCTAssertEqual(info.email, ada.email)
        let before = try await client.accessToken()
        let after = try await client.refresh()
        XCTAssertNotEqual(before, after.accessToken)
        try await client.signOut()
        let refused = await code { try await client.signInSilently() }
        XCTAssertEqual(refused, "login_required")
    }

    func testPasskeys() async throws {
        let ada = try await lab.person("Ada")
        let passkeys = Passkeys(backend: LabBackend(lab: lab, user: ada.id), authenticator: LabDevice(lab: lab, user: ada.id))
        try await passkeys.register()
        let tokens = try await passkeys.signIn()
        XCTAssertEqual(tokens.accessToken.split(separator: ".").count, 3)
        XCTAssertNotNil(tokens.refreshToken)
        // The tokens work like those of a browser sign-in once stored.
        try KeychainTokenStore(service: "live-tests").save(tokens)
        let (client, _) = try client(nil)
        let user = try await client.currentUser()
        XCTAssertEqual(user?.id, ada.id)
        try await client.refresh()
        try await client.signOut(endSession: false)
        // A credential of a device that was never registered is refused.
        let eve = try await lab.person("Eve")
        let stranger = Passkeys(backend: LabBackend(lab: lab, user: eve.id), authenticator: LabDevice(lab: lab, user: eve.id))
        let refused = await code { try await stranger.signIn() }
        XCTAssertNotEqual(refused, "no error")
    }

    func testWrongSettingsAreRefused() throws {
        let origin = try XCTUnwrap(URL(string: "https://login.example.com"))
        let redirect = try XCTUnwrap(URL(string: "com.example.app:/oauth/callback"))
        let plain = try XCTUnwrap(URL(string: "http://login.example.com"))
        XCTAssertThrowsError(try Configuration(loginOrigin: plain, clientID: "pk", redirectURI: redirect))
        XCTAssertThrowsError(try Configuration(loginOrigin: origin, clientID: " ", redirectURI: redirect))
        XCTAssertThrowsError(try Configuration(loginOrigin: origin, clientID: "pk", redirectURI: plain))
        XCTAssertThrowsError(try Configuration(loginOrigin: origin, clientID: "pk", redirectURI: redirect, mode: .oauth(environmentID: " ")))
        XCTAssertThrowsError(try Configuration(loginOrigin: origin, clientID: "pk", redirectURI: redirect, maxRetries: 11))
        XCTAssertEqual(try Configuration(loginOrigin: origin, clientID: "pk", redirectURI: redirect, scopes: ["email"]).requestedScope, "openid email")
    }
}

struct Person: Sendable {
    let id: String
    let email: String
    let organizations: [String: String]
}

/// Trusts the lab's own certificate, in these tests only.
final class LabTrust: NSObject, URLSessionDelegate {
    private let certificate: Data

    init(certificate: Data) { self.certificate = certificate }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge) async
        -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard let trust = challenge.protectionSpace.serverTrust,
              let anchor = SecCertificateCreateWithData(nil, certificate as CFData) else { return (.performDefaultHandling, nil) }
        SecTrustSetAnchorCertificates(trust, [anchor] as CFArray)
        guard SecTrustEvaluateWithError(trust, nil) else { return (.cancelAuthenticationChallenge, nil) }
        return (.useCredential, URLCredential(trust: trust))
    }
}

struct LabError: Error { let message: String }

/// The test lab on the computer (`src/sdks/app-lab.ts` of the end-to-end suite).
struct Lab: Sendable {
    let origin: URL

    func raw(_ path: String, _ body: [String: Any] = [:]) async throws -> Data {
        var request = URLRequest(url: origin.appendingPathComponent(path), timeoutInterval: 60)
        request.httpMethod = "POST"
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await URLSession.shared.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            throw LabError(message: "\(path): \(String(decoding: data, as: UTF8.self))")
        }
        return data
    }

    func call(_ path: String, _ body: [String: Any] = [:]) async throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: await raw(path, body)) as? [String: Any] ?? [:]
    }

    func person(_ name: String, organizations: [String] = []) async throws -> Person {
        let made = try await call("/people", ["name": name, "organizations": organizations])
        return Person(id: made["id"] as? String ?? "", email: made["email"] as? String ?? "",
                      organizations: made["organizations"] as? [String: String] ?? [:])
    }
}

/// A person at a real browser on the computer; without an email they close it.
final class LabBrowser: WebAuthenticator, @unchecked Sendable {
    private let lab: Lab
    private let redirect: String
    private let email: String?
    private let organization: String?
    private let lock = NSLock()
    private var edit: ((inout URLComponents) -> Void)?

    init(lab: Lab, redirect: String, email: String?, organization: String?) {
        self.lab = lab
        self.redirect = redirect
        self.email = email
        self.organization = organization
    }

    /// Alters the next callbacks, like an attacker would.
    func change(_ edit: ((inout URLComponents) -> Void)?) { lock.withLock { self.edit = edit } }

    func authenticate(url: URL, callbackScheme: String?) async throws -> URL {
        var body: [String: Any] = ["url": url.absoluteString, "redirectUri": redirect]
        body["email"] = email
        body["organization"] = organization
        guard let text = try await lab.call("/browser", body)["callback"] as? String, var parts = URLComponents(string: text) else {
            throw OhAuthCatError.cancelled
        }
        lock.withLock { edit }?(&parts)
        guard let callback = parts.url else { throw OhAuthCatError.redirectMismatch }
        return callback
    }
}

struct LabBackend: PasskeyBackend {
    let lab: Lab
    let user: String

    func registrationOptions() async throws -> Data { try await lab.raw("/passkeys/registration-options", ["id": user]) }
    func finishRegistration(credential: Data) async throws {
        _ = try await lab.raw("/passkeys/register", ["id": user, "credential": JSONSerialization.jsonObject(with: credential)])
    }
    func assertionOptions() async throws -> Data { try await lab.raw("/passkeys/authentication-options") }
    func finishAssertion(credential: Data) async throws -> TokenSet {
        let done = try await lab.call("/passkeys/authenticate", ["credential": JSONSerialization.jsonObject(with: credential)])
        let session = done["tokens"] as? [String: Any] ?? done
        guard let access = session["access_token"] as? String, let lifetime = session["expires_in"] as? Double else {
            throw LabError(message: "no tokens in \(done.keys.sorted())")
        }
        return TokenSet(accessToken: access, refreshToken: session["refresh_token"] as? String,
                        idToken: session["id_token"] as? String, expiresAt: Date().timeIntervalSince1970 + lifetime)
    }
}

/// Stands in for Face ID: a software passkey on the computer.
struct LabDevice: PasskeyAuthenticator {
    let lab: Lab
    let user: String

    private func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    func register(_ options: PasskeyRequestOptions) async throws -> Data {
        try await lab.raw("/device/create", ["id": user, "options": [
            "challenge": base64URL(options.challenge), "rp": ["id": options.relyingPartyID],
            "user": ["id": base64URL(options.userID ?? Data()), "name": options.userName ?? ""],
        ]])
    }

    func assert(_ options: PasskeyRequestOptions) async throws -> Data {
        try await lab.raw("/device/get", ["id": user, "options": [
            "challenge": base64URL(options.challenge), "rpId": options.relyingPartyID,
        ]])
    }
}
