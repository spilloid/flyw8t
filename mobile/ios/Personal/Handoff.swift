import Foundation
import Security

struct ProgressInfo: Codable {
    var message: String
    var code: String?
    var seconds: Int
    var ended = false
    var updated = Date()
}

/// Personal Team uses a dedicated, device-only Keychain group shared by
/// the host and its ReplayKit extension. Never fall back to the default group.
private enum Store {
    typealias Query = [String: Any]
    private static func base() throws -> Query {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "FlywatHandoff") as? String,
              group.hasSuffix("." + Server.app + ".handoff"),
              group.first != ".", !group.contains("$") else { throw Failure.refused }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessGroup as String: group,
            kSecAttrService as String: "flywat.personal.screen.handoff.v1",
            kSecAttrSynchronizable as String: false
        ]
    }

    static func clear() throws {
        let result = SecItemDelete(try base() as CFDictionary)
        guard result == errSecSuccess || result == errSecItemNotFound else { throw Failure.refused }
    }

    static func put<T: Encodable>(_ value: T, _ name: String, replace: Bool = false) throws {
        var query = try base()
        query[kSecAttrAccount as String] = name
        let fields: Query = [
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: try JSONEncoder().encode(value)
        ]
        var status = SecItemAdd(query.merging(fields) { _, new in new } as CFDictionary, nil)
        if replace && status == errSecDuplicateItem {
            status = SecItemUpdate(query as CFDictionary, fields as CFDictionary)
        }
        guard status == errSecSuccess else { throw Failure.refused }
    }

    static func get<T: Decodable>(_ name: String, consume: Bool = false) throws -> T {
        var query = try base()
        query[kSecAttrAccount as String] = name
        query[kSecReturnData as String] = true
        query[kSecReturnPersistentRef as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let fields = item as? Query,
              let data = fields[kSecValueData as String] as? Data else { throw Failure.refused }
        if consume {
            // Only the caller that deleted this exact item can use it. A second
            // callback cannot spend the same offer or delete its successor.
            guard let ref = fields[kSecValuePersistentRef as String] as? Data,
                  SecItemDelete([kSecValuePersistentRef as String: ref] as CFDictionary) == errSecSuccess
            else { throw Failure.refused }
        }
        return try JSONDecoder().decode(T.self, from: data)
    }
}

struct Handoff: Codable {
    let id: String
    let invitation: Invitation
    let created: Date

    private struct Status: Codable {
        let owner: String
        let progress: ProgressInfo
    }

    init(_ invitation: Invitation) {
        id = UUID().uuidString
        self.invitation = invitation
        created = Date()
    }

    var fresh: Bool { (0..<45).contains(Date().timeIntervalSince(created)) }
    static func clear() { try? Store.clear() }

    func prepare() throws {
        try Store.clear()
        do {
            try Store.put(id, "current")
            try Store.put(id, "permit." + id)
            try Store.put(self, "offer." + id)
        } catch {
            Self.clear()
            throw Failure.refused
        }
    }

    static func permitted(_ id: String) -> Bool {
        let current: String? = try? Store.get("permit." + id)
        return current == id
    }

    static func take() throws -> Handoff {
        let id: String = try Store.get("current")
        let offer: Handoff = try Store.get("offer." + id, consume: true)
        guard offer.id == id, permitted(id) else { throw Failure.refused }
        guard offer.fresh else {
            let _: String? = try? Store.get("permit." + id, consume: true)
            throw Failure.refused
        }
        return offer
    }

    static func progress() -> ProgressInfo? {
        guard let id: String = try? Store.get("current"),
              let status: Status = try? Store.get("progress." + id), status.owner == id else { return nil }
        guard status.progress.ended || permitted(status.owner) else { return nil }
        guard (0..<15).contains(Date().timeIntervalSince(status.progress.updated)) else {
            clear()
            return nil
        }
        return status.progress
    }

    static func update(_ value: ProgressInfo, id: String) throws {
        guard permitted(id) else { throw Failure.refused }
        try Store.put(Status(owner: id, progress: value), "progress." + id, replace: true)
        if value.ended {
            let _: String = try Store.get("permit." + id, consume: true)
        }
    }
}
