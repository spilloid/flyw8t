import ReplayKit
import WebRTC

final class SampleHandler: RPBroadcastSampleHandler {
    private var publisher: Publisher?
    private var finishing = false

    override func broadcastStarted(withSetupInfo setupInfo: [String: NSObject]?) {
        guard let offer = try? Handoff.take() else {
            return endSystemCapture("Open Flywat and approve a new invitation before sharing.")
        }
        let id = offer.id
        let publisher = Publisher(offer.invitation,
            allowed: { Handoff.permitted(id) },
            report: { try Handoff.update($0, id: id) },
            finish: { [weak self] reason in
                DispatchQueue.main.async { self?.endSystemCapture(reason) }
            })
        self.publisher = publisher
        publisher.start()
    }

    override func broadcastPaused() { publisher?.stop() }
    override func broadcastResumed() { publisher?.stop() }
    override func broadcastFinished() {
        synchronizedFinish()
        publisher?.stop()
        publisher = nil
    }

    @discardableResult private func synchronizedFinish() -> Bool {
        objc_sync_enter(self)
        defer { objc_sync_exit(self) }
        guard !finishing else { return false }
        finishing = true
        return true
    }

    private func endSystemCapture(_ reason: String) {
        guard synchronizedFinish() else { return }
        finishBroadcastWithError(NSError(domain: "Flywat", code: 1,
                                         userInfo: [NSLocalizedDescriptionKey: reason]))
    }

    override func processSampleBuffer(_ sampleBuffer: CMSampleBuffer, with sampleBufferType: RPSampleBufferType) {
        guard sampleBufferType == .video, CMSampleBufferDataIsReady(sampleBuffer) else { return }
        let orientation = CMGetAttachment(sampleBuffer, key: RPVideoSampleOrientationKey as CFString,
                                          attachmentModeOut: nil) as? NSNumber
        let rotation: RTCVideoRotation
        switch orientation?.intValue {
        case 3: rotation = ._180
        case 6: rotation = ._90
        case 8: rotation = ._270
        default: rotation = ._0
        }
        publisher?.submit(sampleBuffer, rotation: rotation)
    }
}
