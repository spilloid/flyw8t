import Foundation
import CoreMedia
import WebRTC

/// One capture owner, one socket, one offer. A session can never reconnect.
final class Publisher: NSObject, RTCPeerConnectionDelegate {
    typealias Object = [String: Any]
    private let queue = DispatchQueue(label: "screen.session")
    private let invitation: Invitation
    private let allowed: () -> Bool
    private let report: (ProgressInfo) throws -> Void
    private let finish: (String) -> Void
    private var deadline = Lease()
    private var timer: DispatchSourceTimer?
    private var socket: URLSessionWebSocketTask?
    private var stopped = false
    private var connecting = false
    private var live = false
    private var code: String?
    private var lastReport: Int?
    private var commitment: String?
    private var answerReceived = false
    private var answerApplied = false
    private var candidates = [RTCIceCandidate]()
    private var peer: RTCPeerConnection?
    private var factory: RTCPeerConnectionFactory?
    private var source: RTCVideoSource?
    private var capturer: RTCVideoCapturer?
    private var track: RTCVideoTrack?
    private var dimensions: CGSize?
    private var sentVideo = false
    private let constraints = RTCMediaConstraints(mandatoryConstraints: nil, optionalConstraints: nil)

    init(_ invitation: Invitation, allowed: @escaping () -> Bool,
         report: @escaping (ProgressInfo) throws -> Void, finish: @escaping (String) -> Void) {
        self.invitation = invitation
        self.allowed = allowed
        self.report = report
        self.finish = finish
    }

    /// Called only after system approval in the component that owns the capture.
    func start() {
        queue.sync {
            guard !stopped, socket == nil else { return }
            guard allowed() else { return end("Sharing cancelled.") }
            deadline = Lease()
            let watch = DispatchSource.makeTimerSource(queue: queue)
            timer = watch
            watch.setEventHandler { [weak self] in self?.check() }
            watch.schedule(deadline: .now(), repeating: .milliseconds(100), leeway: .milliseconds(10))
            watch.resume()
            socket = Server.socket(invitation)
            receive()
            send(["type": "approve"])
        }
    }

    func stop() {
        queue.sync { end("Sharing stopped.") }
    }

    private func check() {
        guard !stopped else { return }
        guard allowed(), deadline.active() else { return end("Sharing stopped. The time limit or connection ended.") }
        let left = ContinuousClock.now.duration(to: deadline.deadline).components
        let seconds = Int(left.seconds) + (left.attoseconds > 0 ? 1 : 0)
        if seconds != lastReport {
            lastReport = seconds
            let text = live ? "Sharing your screen" : code == nil ? "Checking connection…" : "Waiting for viewer…"
            do { try report(ProgressInfo(message: text, code: code, seconds: seconds)) }
            catch { end("Unable to display sharing status.") }
        }
    }

    private func end(_ reason: String) {
        guard !stopped else { return }
        stopped = true
        timer?.cancel()
        timer = nil
        track?.isEnabled = false
        peer?.close()
        peer = nil
        source = nil
        track = nil
        capturer = nil
        candidates.removeAll()
        factory = nil
        if let task = socket {
            task.send(.string(#"{"type":"end"}"#)) { _ in task.cancel(with: .normalClosure, reason: nil) }
            queue.asyncAfter(deadline: .now() + 1) { task.cancel() }
        }
        socket = nil
        try? report(ProgressInfo(message: reason, seconds: 0, ended: true))
        finish(reason)
    }

    private func enqueue(_ action: @escaping (Publisher) -> Void) {
        queue.async { [weak self] in
            guard let self, !self.stopped else { return }
            guard self.deadline.active() else { return self.end("Sharing timed out.") }
            action(self)
        }
    }

    private func send(_ value: Object) {
        guard !stopped, let data = try? JSONSerialization.data(withJSONObject: value) else {
            return end("Sharing stopped.")
        }
        socket?.send(.string(String(decoding: data, as: UTF8.self))) { [weak self] error in
            if error != nil { self?.enqueue { $0.end("Support connection lost.") } }
        }
    }

    private func receive() {
        socket?.receive { [weak self] result in
            self?.enqueue { session in
                guard case let .success(.string(json)) = result,
                      let message = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? Object else {
                    return session.end("Support connection closed.")
                }
                session.onMessage(message)
                session.receive()
            }
        }
    }

    private func onMessage(_ message: Object) {
        switch message["type"] as? String {
        case "heartbeat":
            guard deadline.acknowledge(remaining: message["remaining_ms"] as? Int) else {
                return end("Sharing expired.")
            }
            send(["type": "heartbeat"])
        case "state":
            switch message["state"] as? String {
            case "authorizing" where !connecting: break
            case "connecting": connecting = true
            case "connected" where code != nil && sentVideo:
                live = true
                lastReport = nil
            default: end("The support session ended.")
            }
        case "signal":
            guard connecting, let data = message["data"] as? Object else { return end("Unexpected signal.") }
            signal(data)
        case "ended": end("The support session ended.")
        default: end("Unable to continue sharing.")
        }
    }

    private func signal(_ data: Object) {
        if let commit = data["commit"] as? String, commitment == nil,
           commit.wholeMatch(of: #/[0-9a-f]{64}/#) != nil {
            commitment = commit
            offer()
        } else if let answer = data["sdp"] as? Object, answer["type"] as? String == "answer",
                  let sdp = answer["sdp"] as? String, !answerReceived, let peer,
                  Policy.oneVideo(sdp, direction: "recvonly") {
            answerReceived = true
            peer.setRemoteDescription(RTCSessionDescription(type: .answer, sdp: sdp)) { [weak self] error in
                self?.enqueue { session in
                    guard error == nil else { return session.end("Invalid viewer answer.") }
                    session.answerApplied = true
                    for candidate in session.candidates { session.add(candidate) }
                    session.candidates.removeAll()
                }
            }
        } else if let ice = data["candidate"] as? Object, peer != nil, candidates.count < 64,
                  let sdp = ice["candidate"] as? String, let line = ice["sdpMLineIndex"] as? Int, line == 0 {
            let candidate = RTCIceCandidate(sdp: sdp, sdpMLineIndex: 0, sdpMid: ice["sdpMid"] as? String)
            if answerApplied { add(candidate) } else { candidates.append(candidate) }
        } else {
            end("Unexpected viewer request.")
        }
    }

    private func add(_ candidate: RTCIceCandidate) {
        peer?.add(candidate) { _ in } // A stale ICE candidate need not end a healthy connection.
    }

    private static let initialize: Void = { _ = RTCInitializeSSL() }()

    private func offer() {
        _ = Self.initialize
        let factory = RTCPeerConnectionFactory(encoderFactory: RTCDefaultVideoEncoderFactory(),
                                               decoderFactory: RTCDefaultVideoDecoderFactory())
        self.factory = factory
        let config = RTCConfiguration()
        config.bundlePolicy = .maxBundle
        config.rtcpMuxPolicy = .require
        config.sdpSemantics = .unifiedPlan
        config.iceServers = invitation.ice_servers.map {
            RTCIceServer(urlStrings: $0.urls, username: $0.username, credential: $0.credential)
        }
        guard let peer = factory.peerConnection(with: config, constraints: constraints, delegate: self)
        else { return end("Could not start screen sharing.") }
        self.peer = peer
        let source = factory.videoSource(forScreenCast: true)
        self.source = source
        capturer = RTCVideoCapturer(delegate: source)
        let track = factory.videoTrack(with: source, trackId: "screen")
        self.track = track
        let spec = RTCRtpTransceiverInit()
        spec.direction = .sendOnly
        spec.streamIds = ["screen"]
        guard peer.addTransceiver(with: track, init: spec) != nil else {
            return end("No video sender available.")
        }
        peer.offer(for: constraints) { [weak self] description, error in
            self?.enqueue { session in
                guard error == nil, let description,
                      Policy.oneVideo(description.sdp, direction: "sendonly") else {
                    return session.end("Expected one screen.")
                }
                session.peer?.setLocalDescription(description) { [weak session] error in
                    session?.enqueue { active in
                        guard error == nil else { return active.end("Unable to start sharing.") }
                        active.send(["type": "signal", "data": ["sdp": ["type": "offer", "sdp": description.sdp]]])
                    }
                }
            }
        }
    }

    private func verify(attempt: Int) {
        guard attempt < 30, let peer, peer.senders.count == 1, peer.transceivers.count == 1,
              peer.senders.first?.track?.kind == "video", let commitment else {
            return end("Unable to verify the connection.")
        }
        peer.statistics { [weak self] report in
            self?.enqueue { session in
                let stats = report.statistics
                let transports = stats.values.filter { $0.type == "transport" }
                func certificate(_ field: String) -> Data? {
                    guard let id = transports.first?.values[field] as? String,
                          let cert = stats[id], cert.type == "certificate",
                          let der = cert.values["base64Certificate"] as? String else { return nil }
                    return Data(base64Encoded: der)
                }
                guard transports.count == 1, transports.first?.values["dtlsState"] as? String == "connected",
                      let remote = certificate("remoteCertificateId"), let local = certificate("localCertificateId")
                else {
                    session.queue.asyncAfter(deadline: .now() + 0.1) { [weak session] in
                        session?.enqueue { $0.verify(attempt: attempt + 1) }
                    }
                    return
                }
                guard let sas = Policy.verify(session: session.invitation.session, commitment: commitment,
                                              remote: remote, local: local) else {
                    return session.end("Security check failed. Stop and contact your technician.")
                }
                session.code = sas
                session.lastReport = nil
                session.check()
            }
        }
    }

    /// No buffer is handed to WebRTC until the live transport passes verification.
    func submit(_ sample: CMSampleBuffer, rotation: RTCVideoRotation) {
        queue.sync {
            guard !stopped, code != nil, let source, let capturer,
                  let pixelBuffer = CMSampleBufferGetImageBuffer(sample) else { return }
            guard deadline.active(), peer?.connectionState == .connected else { return end("Connection lost.") }
            let width = CVPixelBufferGetWidth(pixelBuffer)
            let height = CVPixelBufferGetHeight(pixelBuffer)
            let size = CGSize(width: width, height: height)
            if dimensions != size {
                dimensions = size
                let scale = max(1280, width, height)
                source.adaptOutputFormat(toWidth: Int32(width * 640 / scale * 2),
                                         height: Int32(height * 640 / scale * 2), fps: 12)
            }
            let timestamp = CMTimeConvertScale(CMSampleBufferGetPresentationTimeStamp(sample),
                                               timescale: 1_000_000_000, method: .default)
            source.capturer(capturer, didCapture: RTCVideoFrame(buffer: RTCCVPixelBuffer(pixelBuffer: pixelBuffer),
                                                               rotation: rotation, timeStampNs: timestamp.value))
            if !sentVideo {
                sentVideo = true
                send(["type": "media", "state": "connected"])
            }
        }
    }

    func peerConnection(_ peerConnection: RTCPeerConnection, didChange newState: RTCPeerConnectionState) {
        enqueue { session in
            switch newState {
            case .connected: session.verify(attempt: 0)
            case .failed, .closed, .disconnected: session.end("Video connection lost.")
            default: break
            }
        }
    }
    func peerConnection(_ peerConnection: RTCPeerConnection, didGenerate candidate: RTCIceCandidate) {
        enqueue { session in
            let fields: Object = ["candidate": candidate.sdp, "sdpMLineIndex": candidate.sdpMLineIndex,
                                  "sdpMid": candidate.sdpMid ?? "0"]
            session.send(["type": "signal", "data": ["candidate": fields]])
        }
    }
    func peerConnection(_ peerConnection: RTCPeerConnection, didOpen dataChannel: RTCDataChannel) {
        enqueue { $0.end("Unexpected data channel.") }
    }
    func peerConnection(_ peerConnection: RTCPeerConnection, didAdd stream: RTCMediaStream) {
        enqueue { $0.end("Unexpected inbound stream.") }
    }
    func peerConnection(_ peerConnection: RTCPeerConnection, didRemove stream: RTCMediaStream) {}
    func peerConnection(_ peerConnection: RTCPeerConnection, didChange stateChanged: RTCSignalingState) {}
    func peerConnection(_ peerConnection: RTCPeerConnection, didChange newState: RTCIceConnectionState) {}
    func peerConnection(_ peerConnection: RTCPeerConnection, didChange newState: RTCIceGatheringState) {}
    func peerConnection(_ peerConnection: RTCPeerConnection, didRemove candidates: [RTCIceCandidate]) {}
    func peerConnectionShouldNegotiate(_ peerConnection: RTCPeerConnection) {}
}
