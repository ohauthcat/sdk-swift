# Changelog

## 0.0.5

- Re-pinned to ohauthcat-core 522c0ad4 (error catalogue).

- The authorize request now always carries `scope`, `openid profile email` by default, in hosted-login mode too (OIDC Core §3.1.2.1). `Configuration.scopes` overrides it; `openid` is always kept (`Configuration.requestedScope`).
- `OhAuthCatClient.userInfo()` returns the OIDC UserInfo claims (`UserInfo`) with a fresh access token, checks that `sub` matches the ID token (`OhAuthCatError.userInfoSubjectMismatch` otherwise) and clears the session on `invalid_token`. `Configuration.userInfoEndpoint` now returns `/user_management/userinfo` in hosted-login mode.
- `HTTPTransport.sendBearer(_:accessToken:)` (default: the form-encoded `access_token`; `URLSessionTransport` sends a GET with the Bearer header). `ErrorCode.invalidToken` is new and `requiresSignIn`.
- `ErrorCode.unauthorizedClient.requiresSignIn` is now true: a refresh on the OAuth issuer answers `unauthorized_client` when the client is not registered for the refresh grant, and the session is cleared instead of retried.
- Tests pin that RS256-signed ID tokens decode (the ID token is not signature-checked on the device, so the algorithm does not matter).

## 0.0.4

Documentation and packaging only: the published README no longer has the pre-release install-from-source section. No API or behaviour changes.
