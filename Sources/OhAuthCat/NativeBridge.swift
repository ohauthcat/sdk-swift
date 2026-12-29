import Foundation
import Security

/// Keyed secret storage used by the React Native bridge.
public protocol KeyedSecretStore: Sendable {
    func read(_ key: String) throws -> String?
    func write(_ key: String, _ value: String) throws
    func delete(_ key: String) throws
}

/// Keychain items per key (AfterFirstUnlockThisDeviceOnly, never synced).
public struct KeychainKeyedStore: KeyedSecretStore {
    let service: String
    public init(service: String = "com.ohauthcat.rn") { self.service = service }

    public func read(_ key: String) throws -> String? {
        let s = KeychainTokenStore(service: service, account: key)
        return try s.loadData().map { String(decoding: $0, as: UTF8.self) }
    }

    public func write(_ key: String, _ value: String) throws {
        try KeychainTokenStore(service: service, account: key).saveData(Data(value.utf8))
    }

    public func delete(_ key: String) throws { try KeychainTokenStore(service: service, account: key).clear() }
}

/// In-memory keyed store for tests.
public final class InMemoryKeyedStore: KeyedSecretStore, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: String] = [:]
    public init() {}
    public func read(_ key: String) throws -> String? { lock.withLock { values[key] } }
    public func write(_ key: String, _ value: String) throws { lock.withLock { values[key] = value } }
    public func delete(_ key: String) throws { _ = lock.withLock { values.removeValue(forKey: key) } }
}

/// The platform half of the React Native SDK, free of React Native types so
/// `swift test` covers it; the RN `OhAuthCatModule` delegates to it. Every
/// input from JavaScript is validated here. Apps don't use it: it can change
/// in any release.
public struct NativeBridge: Sendable {
    public static let maxRandom = 1024
    public static let maxValue = 64 * 1024

    let store: KeyedSecretStore
    let browser: WebAuthenticator
    let passkeys: PasskeyAuthenticator?

    public init(store: KeyedSecretStore = KeychainKeyedStore(), browser: WebAuthenticator, passkeys: PasskeyAuthenticator? = nil) {
        self.store = store
        self.browser = browser
        self.passkeys = passkeys
    }

    public func randomBytesBase64(_ length: Int) throws -> String {
        guard (1...Self.maxRandom).contains(length) else {
            throw OhAuthCatError.invalidConfiguration("length must be 1...\(Self.maxRandom)")
        }
        return Random.token(byteCount: length)
    }

    public func openAuthSession(url: String, redirectURI: String) async throws -> String {
        guard let u = URL(string: url), let host = u.host, !host.isEmpty,
              u.scheme == "https" || Configuration.isLoopback(u) else {
            throw OhAuthCatError.invalidConfiguration("url must be https")
        }
        guard let r = URL(string: redirectURI), let scheme = r.scheme, !scheme.isEmpty else {
            throw OhAuthCatError.invalidConfiguration("redirectUri is not a valid URI")
        }
        return try await browser.authenticate(url: u, callbackScheme: scheme).absoluteString
    }

    public func secureGet(_ key: String) throws -> String? { try store.read(Self.check(key)) }

    public func secureSet(_ key: String, _ value: String) throws {
        guard value.utf8.count <= Self.maxValue else { throw OhAuthCatError.invalidConfiguration("value too large") }
        try store.write(Self.check(key), value)
    }

    public func secureRemove(_ key: String) throws { try store.delete(Self.check(key)) }

    public var hasPasskeys: Bool { passkeys != nil }

    public func passkeyRegister(_ optionsJSON: String) async throws -> String {
        let a = try need()
        return String(decoding: try await a.register(PasskeyRequestOptions(json: Data(optionsJSON.utf8))), as: UTF8.self)
    }

    public func passkeyAssert(_ optionsJSON: String) async throws -> String {
        let a = try need()
        return String(decoding: try await a.assert(PasskeyRequestOptions(json: Data(optionsJSON.utf8))), as: UTF8.self)
    }

    private func need() throws -> PasskeyAuthenticator {
        guard let passkeys else { throw OhAuthCatError.passkeyUnavailable("no passkey support") }
        return passkeys
    }

    static func check(_ key: String) throws -> String {
        let ok = !key.isEmpty && key.count <= 128
            && key.unicodeScalars.allSatisfy { CharacterSet(charactersIn: "._-").contains($0) || ($0.isASCII && CharacterSet.alphanumerics.contains($0)) }
        guard ok else { throw OhAuthCatError.invalidConfiguration("invalid storage key") }
        return key
    }

    /// The error code JavaScript sees; matches the TS `ClientErrorKind` values.
    public static func code(of error: Error) -> String {
        switch error as? OhAuthCatError {
        case .cancelled?: return "cancelled"
        case .invalidConfiguration?: return "configuration_invalid"
        case .signInInProgress?: return "sign_in_in_progress"
        case .storage?: return "storage"
        case .passkeyUnavailable?: return "passkey_unavailable"
        case .network?: return "transport_error"
        case .invalidResponse?: return "response_invalid"
        default: return "native_error"
        }
    }
}
