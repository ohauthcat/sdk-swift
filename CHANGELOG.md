# Changelog

## 1.0.3 (2026-12-31)

- No changes to the code. The version moves together with the other OhAuthCat packages, some of which fix a security issue.

## 1.0.1 (2026-12-31)

- No changes to the code. The version moves together with the other OhAuthCat packages, some of which fix bugs.

## 1.0.0 (2026-12-28)

- The code of a wrong or missing setting is `configuration_invalid`, and of an answer that can't be read `response_invalid`, as in every OhAuthCat SDK. They were `invalid_configuration` and `invalid_response`. The names of the error cases don't change.
- An ID token for another organization than the one that the sign-in asked for now has its own case, `.organizationMismatch`: it was `.invalidIDToken` with the reason `org_id`. A token without an organization is refused too; before, it was accepted.
- A second sign-in while one is open throws `.signInInProgress`. It was `.invalidConfiguration`.
- The text (`print`, `dump`, string interpolation) of a `TokenSet`, a `PKCE` or an `HTTPFormResponse` no longer contains the tokens or the verifier.
- A 409 `idempotency_key_in_progress` answer is now retried. The SDK looked for a code the API never sends.

## 0.0.5

- The error codes follow the current API.

- The authorize request now always carries `scope`, `openid profile email` by default, in hosted-login mode too (OIDC Core §3.1.2.1). `Configuration.scopes` overrides it; `openid` is always kept (`Configuration.requestedScope`).
- `OhAuthCatClient.userInfo()` returns the OIDC UserInfo claims (`UserInfo`) with a fresh access token, checks that `sub` matches the ID token (`OhAuthCatError.userInfoSubjectMismatch` otherwise) and clears the session on `invalid_token`. `Configuration.userInfoEndpoint` now returns `/user_management/userinfo` in hosted-login mode.
- `HTTPTransport.sendBearer(_:accessToken:)` (default: the form-encoded `access_token`; `URLSessionTransport` sends a GET with the Bearer header). `ErrorCode.invalidToken` is new and `requiresSignIn`.
- `ErrorCode.unauthorizedClient.requiresSignIn` is now true: a refresh on the OAuth issuer answers `unauthorized_client` when the client is not registered for the refresh grant, and the session is cleared instead of retried.
- Tests pin that RS256-signed ID tokens decode (the ID token is not signature-checked on the device, so the algorithm does not matter).

## 0.0.4

Documentation and packaging only: the published README no longer has the pre-release install-from-source section. No API or behaviour changes.
