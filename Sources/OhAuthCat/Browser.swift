import Foundation
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

/// Opens the hosted login in the system browser and returns the callback URL.
public protocol WebAuthenticator: Sendable {
    func authenticate(url: URL, callbackScheme: String?) async throws -> URL
}

#if canImport(AuthenticationServices) && (os(iOS) || os(macOS))
/// ASWebAuthenticationSession: the system browser, sharing cookies with
/// Safari unless `ephemeral` is set (an ephemeral session cannot reuse a
/// hosted-login session, so organization switches would ask again).
@MainActor
public final class SystemWebAuthenticator: NSObject, WebAuthenticator, ASWebAuthenticationPresentationContextProviding {
    private let anchor: @MainActor () -> ASPresentationAnchor
    private let ephemeral: Bool
    private var session: ASWebAuthenticationSession?

    public init(ephemeral: Bool = false, anchor: @escaping @MainActor () -> ASPresentationAnchor) {
        self.anchor = anchor
        self.ephemeral = ephemeral
    }

    public nonisolated func authenticate(url: URL, callbackScheme: String?) async throws -> URL {
        try await start(url: url, callbackScheme: callbackScheme)
    }

    private func start(url: URL, callbackScheme: String?) async throws -> URL {
        guard session == nil else { throw OhAuthCatError.invalidConfiguration("a sign-in is already in progress") }
        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<URL, Error>) in
            let s = ASWebAuthenticationSession(url: url, callbackURLScheme: callbackScheme) { [weak self] callback, error in
                Task { @MainActor in self?.session = nil }
                if let callback { cont.resume(returning: callback); return }
                if let e = error as? ASWebAuthenticationSessionError, e.code == .canceledLogin {
                    cont.resume(throwing: OhAuthCatError.cancelled); return
                }
                cont.resume(throwing: OhAuthCatError.network(error?.localizedDescription ?? "browser failed"))
            }
            s.presentationContextProvider = self
            s.prefersEphemeralWebBrowserSession = ephemeral
            session = s
            if !s.start() {
                session = nil
                cont.resume(throwing: OhAuthCatError.invalidConfiguration("the browser session could not start"))
            }
        }
    }

    public nonisolated func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated { anchor() }
    }
}
#endif
