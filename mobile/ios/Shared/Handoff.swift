import Foundation

struct ProgressInfo: Codable {
    var message: String
    var code: String?
    var seconds: Int
    var ended = false
    var updated = Date()
}

/// Single-use transfer between the two signed targets. No invitation URL, screen or
/// media credentials are written to defaults, iCloud, logs or the status record.
struct Handoff: Codable {
    let id: String
    let invitation: Invitation
    let created: Date

    init(_ invitation: Invitation) {
        id = UUID().uuidString
        self.invitation = invitation
        created = Date()
    }

    private static func url(_ name: String) throws -> URL {
        guard let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group." + Server.app) else {
            throw Failure.refused
        }
        let directory = root.appendingPathComponent("Library/Caches/Session", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory.appendingPathComponent(name)
    }
    private static func write<T: Encodable>(_ value: T, to name: String) throws {
        try JSONEncoder().encode(value).write(to: url(name), options: [.atomic, .completeFileProtection])
    }
    private static func read<T: Decodable>(_ name: String) throws -> T {
        try JSONDecoder().decode(T.self, from: Data(contentsOf: url(name)))
    }
    static func clear() {
        for file in ["permit", "offer", "progress"] { try? FileManager.default.removeItem(at: url(file)) }
    }
    var fresh: Bool { (0..<45).contains(Date().timeIntervalSince(created)) }
    static func permitted(_ id: String) -> Bool {
        let current: String? = try? read("permit")
        return current == id
    }
    func prepare() throws {
        Self.clear()
        try Self.write(id, to: "permit")
        try Self.write(self, to: "offer")
    }
    static func take() throws -> Handoff {
        let offer: Handoff = try read("offer")
        try FileManager.default.removeItem(at: url("offer"))
        guard offer.fresh, permitted(offer.id) else { throw Failure.refused }
        return offer
    }
    static func progress() -> ProgressInfo? { try? read("progress") }
    static func update(_ value: ProgressInfo, id: String) throws {
        guard permitted(id) else { throw Failure.refused }
        try write(value, to: "progress")
        if value.ended { try? FileManager.default.removeItem(at: url("permit")) }
    }
}
