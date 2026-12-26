import Foundation

@main struct Checks {
    static func main() {
        let host = "example.org"
        let token = String(repeating: "_a", count: 21) + "0"
        let link = "https://example.org/mobile/join#\(token)"
        precondition(Policy.invite(URL(string: link)!, host: host) == token)
        for bad in [link + "x", "http://example.org/mobile/join#\(token)", "https://example.org/mobile/join?q=1#\(token)", "https://example.org@evil.example/mobile/join#\(token)", "https://example.org/mobile#\(token)"] {
            precondition(Policy.invite(URL(string: bad)!, host: host) == nil)
        }
        precondition(Policy.code("001 999 555") == "001999555")
        precondition(Policy.code("123456") == nil)
        precondition(Policy.code("12345678a") == nil)
        let answer = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=recvonly\r\n"
        precondition(Policy.oneVideo(answer, direction: "recvonly"))
        precondition(!Policy.oneVideo(answer + "m=audio 0 RTP/SAVPF 120\r\n", direction: "recvonly"))
        precondition(!Policy.oneVideo(answer, direction: "sendonly"))
        let digest = "b8ee57b6dba72e7712f3f6ea2a68a97c00cb57132c73b1fcd6753cb76a5de36e"
        let local = Data("phone".utf8)
        let remote = Data("tech".utf8)
        precondition(Policy.verify(session: "example", commitment: digest, remote: remote, local: local) == "413866")
        precondition(Policy.verify(session: "example", commitment: digest, remote: local, local: remote) == nil)
        precondition(Policy.verify(session: "other", commitment: digest, remote: remote, local: local) == nil)
        let start = ContinuousClock.now
        var lease = Lease(now: start)
        precondition(!lease.active(now: start + .seconds(15)))
        precondition(!lease.acknowledge(remaining: 3000, now: start + .seconds(16)))
        precondition(lease.acknowledge(remaining: 7_200_000, now: start + .seconds(5)))
        precondition(lease.deadline == start + .seconds(7200))
        precondition(lease.acknowledge(remaining: 2000, now: start + .seconds(6)))
        precondition(lease.acknowledge(remaining: 7_200_000, now: start + .seconds(7)))
        precondition(!lease.active(now: start + .seconds(8)))
        var full = Lease(now: start)
        for second in stride(from: 4, to: 7200, by: 4) {
            precondition(full.acknowledge(remaining: 7_200_000, now: start + .seconds(second)))
        }
        precondition(full.active(now: start + .seconds(7199)))
        precondition(!full.active(now: start + .seconds(7200)))
        precondition(!full.acknowledge(remaining: 1, now: start + .seconds(7200)))
        print("Invitation, video, comparison code, watchdog and deadline checks passed.")
    }
}
