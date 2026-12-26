import Foundation
import CryptoKit

enum Policy {
    static func invite(_ url: URL, host: String) -> String? {
        guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              parts.scheme == "https", parts.host?.lowercased() == host.lowercased(),
              parts.user == nil, parts.password == nil, parts.port == nil,
              parts.percentEncodedPath == "/mobile/join", parts.query == nil,
              let token = parts.percentEncodedFragment,
              token.wholeMatch(of: #/[a-zA-Z0-9_-]{43}/#) != nil else { return nil }
        return token
    }

    static func code(_ value: String) -> String? {
        let digits = value.filter { $0 != " " && $0 != "-" }
        return digits.wholeMatch(of: #/[0-9]{9}/#) == nil ? nil : digits
    }

    static func oneVideo(_ sdp: String, direction: String) -> Bool {
        let lines = sdp.split(whereSeparator: \.isNewline)
        let media = lines.filter { $0.hasPrefix("m=") }
        return media.count == 1 && media[0].hasPrefix("m=video ") &&
            !media[0].hasPrefix("m=video 0 ") && lines.contains { $0 == "a=" + direction }
    }

    /// The caller supplies only certificate bytes from the negotiated DTLS transport.
    static func verify(session: String, commitment: String, remote: Data, local: Data) -> String? {
        guard !remote.isEmpty, !local.isEmpty else { return nil }
        func fingerprint(_ data: Data) -> String {
            SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        }
        let tech = fingerprint(remote)
        guard fingerprint(Data("flyw8t-sas-commit-v1|\(session)|\(tech)".utf8)) == commitment else { return nil }
        let digest = SHA256.hash(data: Data("flyw8t-sas-v1|\(session)|\(tech)|\(fingerprint(local))".utf8))
        let n = digest.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        return String(format: "%06u", n % 1_000_000)
    }
}

/// ContinuousClock advances even if the application or phone sleeps.
struct Lease {
    private(set) var deadline: ContinuousClock.Instant
    private var heartbeat: ContinuousClock.Instant
    init(now: ContinuousClock.Instant = .now) {
        deadline = now + .seconds(7200)
        heartbeat = now
    }
    mutating func acknowledge(remaining: Int?, now: ContinuousClock.Instant = .now) -> Bool {
        guard active(now: now) else { return false }
        heartbeat = now
        if let remaining {
            guard (1...7_200_000).contains(remaining) else { return false }
            deadline = min(deadline, now + .milliseconds(remaining))
        }
        return true
    }
    func active(now: ContinuousClock.Instant = .now) -> Bool {
        now < deadline && now < heartbeat + .seconds(15)
    }
}
