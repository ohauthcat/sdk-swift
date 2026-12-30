# OhAuthCat for iOS and macOS

End-user sign-in through the OhAuthCat hosted login, as a Swift package (iOS 15+, macOS 12+, no dependencies).

## Install

```swift
// Swift Package Manager
.package(url: "https://github.com/ohauthcat/sdk-swift.git", exact: "1.0.1")
```

CocoaPods (trunk is read-only from 2 December 2026; 0.0.3 is the last trunk version, later versions only through the tag):

```ruby
pod "OhAuthCat", :git => "https://github.com/ohauthcat/sdk-swift.git", :tag => "1.0.1"
```

The package is served from the public release repository `github.com/ohauthcat/sdk-swift` (Swift Package Manager and CocoaPods resolve its `1.0.1` tag). In Xcode: File > Add Package Dependencies, enter `https://github.com/ohauthcat/sdk-swift.git`, and choose "Exact Version" 1.0.1.

Documentation: https://docs.ohauthcat.com. Licensed under the OhAuthCat SDK Licence (see `LICENSE`); third-party notices are in `THIRD_PARTY_LICENSES`.

- Hosted login in `ASWebAuthenticationSession` with PKCE (S256), `state` and `nonce`; the callback must match the redirect URI exactly, and an `iss` in it must be the configured issuer (RFC 9207).
- Tokens in the Keychain (`AfterFirstUnlockThisDeviceOnly`, never synced).
- `accessToken()` refreshes once for all concurrent callers (refresh tokens rotate; a reused one revokes the session and the SDK clears it).
- `signOut()` always clears the local session. With an ID token it ends the hosted session through the issuer's `end_session_endpoint` (`/oauth/{env}/logout` in OAuth provider mode, with `id_token_hint`, `post_logout_redirect_uri` and `state`; register `redirectURI` in the client's `post_logout_redirect_uris`); otherwise it revokes the refresh token (RFC 7009).
- `switchOrganization(_:)` re-runs the hosted login with `organization_id`; a live hosted session completes without credentials.
- Passkeys through one seam: `Passkeys(backend:authenticator:)` with `PlatformPasskeyAuthenticator` (AuthenticationServices).
- Typed errors: `OhAuthCatError`, with catalogue codes in `ErrorCode`.

```swift
let config = try Configuration(
    loginOrigin: URL(string: "https://login.ohauthcat.com")!,
    clientID: "pk_live_…",
    redirectURI: URL(string: "com.example.app:/oauth/callback")!)
let client = OhAuthCatClient(configuration: config,
                             browser: SystemWebAuthenticator { window })
let user = try await client.signIn()
let token = try await client.accessToken()
```

Use `mode: .oauth(environmentID:)` to sign in against the environment's OAuth/OIDC provider (adds revocation). Register the redirect URI on the environment first.

## Scopes and UserInfo

Every authorize request carries `scope=openid profile email` (OIDC Core §3.1.2.1 requires `openid`). Pass `scopes:` to `Configuration` to ask for fewer or more claims (`openid`, `profile`, `email`, `offline_access`); `openid` is always added. Refresh tokens are issued either way.

```swift
let info = try await client.userInfo()   // UserInfo(sub:email:emailVerified:name:givenName:familyName:)
```

`userInfo()` calls the issuer's UserInfo endpoint (`/user_management/userinfo` for hosted login) with a fresh access token, refreshing first when needed. It throws `.userInfoSubjectMismatch` when the response's `sub` is not the ID token's (OIDC Core §5.3.2), and `.server(code: .invalidToken, status: 401)` after clearing the local session when the server says the session has ended.

## Notes

- The ID token comes straight from the token endpoint over TLS, so the SDK checks `iss`, `aud`, `exp`, `nonce` and `sub` but not the signature (OIDC Core §3.1.3.7). Your backend must verify access tokens against the JWKS.
- `signOut()` clears the device, then ends the hosted login session (OIDC RP-initiated logout with `id_token_hint`, returning to `redirectURI`, which must be a registered redirect URI). `signOut(endSession: false)` keeps the hosted session and revokes the refresh token instead.
- `signInSilently()` sends `prompt=none`: it completes from a live hosted session or throws `login_required`.

## Native passkeys: wiring `PasskeyBackend` to your backend

The secret key never ships in the app. `PasskeyBackend` calls **your own backend**, and your backend calls OhAuthCat's headless passkey routes with its secret key through the server SDKs: `NativePasskeys` in Node (`@ohauthcat/node`), `NativePasskeys` / `AsyncNativePasskeys` in Python, `ohauthcat.NewNativePasskeys` in Go.

| `PasskeyBackend` method | Your endpoint (example)                                | Your backend calls                    | OhAuthCat route                                            |
| ----------------------- | ------------------------------------------------------ | ------------------------------------- | ---------------------------------------------------------- |
| `registrationOptions`   | `POST /passkeys/registration_options` (signed-in user) | `registrationOptions(userId)`         | `POST /v1/users/{user}/passkeys/registration_options`      |
| `finishRegistration`    | `POST /passkeys`                                       | `register(userId, credential, name?)` | `POST /v1/users/{user}/passkeys`                           |
| `assertionOptions`      | `POST /passkeys/authentication_options`                | `authenticationOptions()`             | `POST /v1/user_management/passkeys/authentication_options` |
| `finishAssertion`       | `POST /passkeys/authenticate`                          | `authenticate(credential)`            | `POST /v1/user_management/passkeys/authenticate`           |

- Take the user ID for registration from your own authenticated session, never from the request body.
- The options are bound to the environment's sign-in relying party: `signin.<domain>` by default. List the app in the environment's `native_app_origins` (`ios:<team>.<bundle>`, `android:apk-key-hash:<hash>`) and add the `webcredentials:` / Digital Asset Links association for the sign-in host.
- Once the environment activates a custom sign-in host (`PUT /v1/environment/signin_host`; read the current one and its `rp_id` with `GET /v1/environment/signin_host`), new passkeys use that host (or its registrable domain, with `rp_id_scope: registrable_domain`) as their RP ID. Add that host to the app's associated domains (`webcredentials:<host>`) and serve `/.well-known/assetlinks.json` for it before switching, or new passkeys fail on device. Passkeys created earlier keep working only under `signin.<domain>`, so keep that association too.
- Forward the options as the API returns them; the SDK accepts the `public_key` wrapper, a `publicKey` wrapper or the bare options.
- `authenticate` returns the end user it signed in, not tokens. Your backend creates its own session for that user and returns it as the `TokenSet` from `finishAssertion`.

## Versions

From 1.0.0 on, a change that breaks your code comes only in a new major version. The API can add
fields, values and error codes at any time. That is not a breaking change, and this version keeps
them: have a default case for a value that you don't know. A `switch` over `OhAuthCatError` needs a
`default` branch too, because a new version can add a case.

