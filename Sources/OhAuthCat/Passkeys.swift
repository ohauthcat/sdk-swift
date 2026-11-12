import Foundation
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

/// WebAuthn options as the server sends them (the subset native platforms need).
public struct PasskeyRequestOptions: Equatable, Sendable {
    public let challenge: Data
    public let relyingPartyID: String
    /// Set for registration; nil for an assertion.
    public let userID: Data?
    public let userName: String?

    /// Parses `publicKey` creation or request options JSON (WebAuthn L3
    /// JSON form, base64url binary fields; a top-level `publicKey` wrapper is accepted).
    public init(json: Data) throws {
        guard var obj = try? JSONSerialization.jsonObject(with: json) as? [String: Any] else {
            throw OhAuthCatError.invalidResponse
        }
        // `public_key` is how the OhAuthCat API wraps options a backend may forward as is.
        if let inner = (obj["publicKey"] ?? obj["public_key"]) as? [String: Any] { obj = inner }
        guard let c = obj["challenge"] as? String, let challenge = Data(base64URLEncoded: c), !challenge.isEmpty else {
            throw OhAuthCatError.invalidResponse
        }
        let rp = (obj["rp"] as? [String: Any])?["id"] as? String ?? obj["rpId"] as? String
        guard let rp, !rp.isEmpty else { throw OhAuthCatError.invalidResponse }
        self.challenge = challenge
        self.relyingPartyID = rp
        if let user = obj["user"] as? [String: Any] {
            guard let idStr = user["id"] as? String, let id = Data(base64URLEncoded: idStr) else {
                throw OhAuthCatError.invalidResponse
            }
            userID = id
            userName = user["name"] as? String
        } else {
            userID = nil
            userName = nil
        }
    }
}

/// The server side of a passkey ceremony: your own backend endpoints, which
/// call OhAuthCat's headless passkey routes with the secret key (the server
/// SDKs' `NativePasskeys`). Never put a secret key on the device. Payloads
/// are WebAuthn JSON.
public protocol PasskeyBackend: Sendable {
    func registrationOptions() async throws -> Data
    func finishRegistration(credential: Data) async throws
    func assertionOptions() async throws -> Data
    func finishAssertion(credential: Data) async throws -> TokenSet
}

/// The platform side: AuthenticationServices on Apple platforms.
public protocol PasskeyAuthenticator: Sendable {
    /// Returns the WebAuthn registration response JSON.
    func register(_ options: PasskeyRequestOptions) async throws -> Data
    /// Returns the WebAuthn assertion response JSON.
    func assert(_ options: PasskeyRequestOptions) async throws -> Data
}

/// Runs passkey ceremonies through one seam: backend options, platform
/// ceremony, backend verification.
public struct Passkeys: Sendable {
    let backend: PasskeyBackend
    let authenticator: PasskeyAuthenticator

    public init(backend: PasskeyBackend, authenticator: PasskeyAuthenticator) {
        self.backend = backend
        self.authenticator = authenticator
    }

    public func register() async throws {
        let opts = try PasskeyRequestOptions(json: try await backend.registrationOptions())
        guard opts.userID != nil else { throw OhAuthCatError.invalidResponse }
        try await backend.finishRegistration(credential: try await authenticator.register(opts))
    }

    public func signIn() async throws -> TokenSet {
        let opts = try PasskeyRequestOptions(json: try await backend.assertionOptions())
        return try await backend.finishAssertion(credential: try await authenticator.assert(opts))
    }
}

#if canImport(AuthenticationServices) && (os(iOS) || os(macOS))
/// AuthenticationServices passkeys (iOS 15+, macOS 12+). The app must list
/// the relying party in its Associated Domains (`webcredentials:`).
@MainActor
public final class PlatformPasskeyAuthenticator: NSObject, PasskeyAuthenticator,
    ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private let anchor: @MainActor () -> ASPresentationAnchor
    private var pending: CheckedContinuation<Data, Error>?

    public init(anchor: @escaping @MainActor () -> ASPresentationAnchor) { self.anchor = anchor }

    public nonisolated func register(_ o: PasskeyRequestOptions) async throws -> Data {
        try await run { () throws -> ASAuthorizationRequest in
            guard let uid = o.userID else { throw OhAuthCatError.invalidResponse }
            let p = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: o.relyingPartyID)
            return p.createCredentialRegistrationRequest(challenge: o.challenge, name: o.userName ?? "", userID: uid)
        }
    }

    public nonisolated func assert(_ o: PasskeyRequestOptions) async throws -> Data {
        try await run { () throws -> ASAuthorizationRequest in
            ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: o.relyingPartyID)
                .createCredentialAssertionRequest(challenge: o.challenge)
        }
    }

    private func run(_ make: () throws -> ASAuthorizationRequest) async throws -> Data {
        guard pending == nil else { throw OhAuthCatError.passkeyUnavailable("a passkey ceremony is in progress") }
        let req = try make()
        return try await withCheckedThrowingContinuation { cont in
            pending = cont
            let c = ASAuthorizationController(authorizationRequests: [req])
            c.delegate = self
            c.presentationContextProvider = self
            c.performRequests()
        }
    }

    private func finish(_ r: Result<Data, Error>) {
        let c = pending
        pending = nil
        c?.resume(with: r)
    }

    public nonisolated func authorizationController(controller: ASAuthorizationController,
                                                    didCompleteWithAuthorization auth: ASAuthorization) {
        MainActor.assumeIsolated {
            if let reg = auth.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration {
                finish(Result { try PasskeyJSON.registration(id: reg.credentialID, clientData: reg.rawClientDataJSON,
                                                             attestation: reg.rawAttestationObject) })
            } else if let a = auth.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion {
                finish(Result { try PasskeyJSON.assertion(id: a.credentialID, clientData: a.rawClientDataJSON,
                                                          authenticatorData: a.rawAuthenticatorData,
                                                          signature: a.signature, userHandle: a.userID) })
            } else {
                finish(.failure(OhAuthCatError.passkeyUnavailable("unexpected credential")))
            }
        }
    }

    public nonisolated func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        let cancelled = (error as? ASAuthorizationError)?.code == .canceled
        MainActor.assumeIsolated {
            finish(.failure(cancelled ? OhAuthCatError.cancelled : OhAuthCatError.passkeyUnavailable(error.localizedDescription)))
        }
    }

    public nonisolated func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        MainActor.assumeIsolated { anchor() }
    }
}
#endif

/// Builds WebAuthn JSON responses (base64url fields) from platform output.
enum PasskeyJSON {
    static func registration(id: Data, clientData: Data, attestation: Data?) throws -> Data {
        guard let attestation else { throw OhAuthCatError.passkeyUnavailable("no attestation object") }
        return try JSONSerialization.data(withJSONObject: [
            "id": id.base64URLEncoded(), "rawId": id.base64URLEncoded(), "type": "public-key",
            "response": ["clientDataJSON": clientData.base64URLEncoded(), "attestationObject": attestation.base64URLEncoded()],
        ], options: [.sortedKeys])
    }

    static func assertion(id: Data, clientData: Data, authenticatorData: Data, signature: Data, userHandle: Data?) throws -> Data {
        var response: [String: String] = [
            "clientDataJSON": clientData.base64URLEncoded(), "authenticatorData": authenticatorData.base64URLEncoded(),
            "signature": signature.base64URLEncoded(),
        ]
        if let userHandle { response["userHandle"] = userHandle.base64URLEncoded() }
        return try JSONSerialization.data(withJSONObject: [
            "id": id.base64URLEncoded(), "rawId": id.base64URLEncoded(), "type": "public-key", "response": response,
        ], options: [.sortedKeys])
    }
}
