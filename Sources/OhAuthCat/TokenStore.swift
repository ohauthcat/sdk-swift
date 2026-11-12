import Foundation
import Security

/// Where the session's tokens live. Apps use `KeychainTokenStore`.
public protocol TokenStore: Sendable {
    func load() throws -> TokenSet?
    func save(_ tokens: TokenSet) throws
    func clear() throws
}

/// Keychain-backed store: a generic password item readable only on this
/// device after the first unlock, never synced to iCloud.
public struct KeychainTokenStore: TokenStore {
    let service: String
    let account: String
    let accessGroup: String?

    public init(service: String = "com.ohauthcat.sdk", account: String = "session", accessGroup: String? = nil) {
        self.service = service
        self.account = account
        self.accessGroup = accessGroup
    }

    private var query: [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        return q
    }

    func loadData() throws -> Data? {
        var q = query
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = out as? Data else { throw OhAuthCatError.storage("keychain read \(status)") }
        return data
    }

    public func load() throws -> TokenSet? {
        guard let data = try loadData() else { return nil }
        do {
            return try JSONDecoder().decode(TokenSet.self, from: data)
        } catch {
            try? clear()
            return nil
        }
    }

    public func save(_ tokens: TokenSet) throws {
        try saveData(try JSONEncoder().encode(tokens))
    }

    func saveData(_ data: Data) throws {
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        var status = SecItemUpdate(query as CFDictionary, attrs as CFDictionary)
        if status == errSecItemNotFound {
            var add = query
            add.merge(attrs) { $1 }
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw OhAuthCatError.storage("keychain write \(status)") }
    }

    public func clear() throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw OhAuthCatError.storage("keychain delete \(status)")
        }
    }
}

/// In-memory store for tests and previews. Never use it in a shipped app.
public final class InMemoryTokenStore: TokenStore, @unchecked Sendable {
    private let lock = NSLock()
    private var tokens: TokenSet?
    public init(_ tokens: TokenSet? = nil) { self.tokens = tokens }
    public func load() throws -> TokenSet? { lock.withLock { tokens } }
    public func save(_ t: TokenSet) throws { lock.withLock { tokens = t } }
    public func clear() throws { lock.withLock { tokens = nil } }
}
