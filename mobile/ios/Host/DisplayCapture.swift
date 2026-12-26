#if FLYWAT_CAPTUREKIT
import ScreenCaptureKit
import CoreMedia
import CoreVideo
import WebRTC

/// iOS 27 runs full-display capture in the host's screen-capture background mode.
/// This path never writes a credential or launches the ReplayKit extension.
@available(iOS 27.0, *)
final class DisplayCapture: NSObject, SCContentSharingPickerObserver, SCStreamOutput, SCStreamDelegate {
    private let picker = SCContentSharingPicker.shared
    private let invitation: Invitation
    private let report: (ProgressInfo) -> Void
    private let finished: (String) -> Void
    private let expires = ContinuousClock.now + .seconds(45)
    private var stopped = false
    private var stream: SCStream?
    private var publisher: Publisher?

    init(_ invitation: Invitation, report: @escaping (ProgressInfo) -> Void, finished: @escaping (String) -> Void) {
        self.invitation = invitation
        self.report = report
        self.finished = finished
    }

    func present() {
        var options = SCContentSharingPickerConfiguration()
        options.showsMicrophoneControl = false
        picker.defaultConfiguration = options
        picker.add(self)
        picker.isActive = true
        picker.present()
        DispatchQueue.main.asyncAfter(deadline: .now() + 45) { [weak self] in
            guard let self, self.publisher == nil else { return }
            self.stop("Screen selection expired.")
        }
    }

    func stop(_ message: String) {
        guard !stopped else { return }
        stopped = true
        picker.remove(self)
        picker.isActive = false
        if let publisher { publisher.stop() }
        else { Server.decline(invitation) }
        publisher = nil
        if let stream {
            self.stream = nil
            Task { try? await stream.stopCapture() }
        }
        finished(message)
    }

    func contentSharingPicker(_ picker: SCContentSharingPicker, didUpdateWith filter: SCContentFilter, for stream: SCStream?) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            guard !self.stopped, self.stream == nil, stream == nil,
                  ContinuousClock.now < self.expires else { return self.stop("Screen selection ended.") }
            let config = SCStreamConfiguration()
            config.capturesAudio = false
            config.captureMicrophone = false
            config.minimumFrameInterval = CMTime(value: 1, timescale: 12)
            config.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
            config.queueDepth = 3
            let capture = SCStream(filter: filter, configuration: config, delegate: self)
            self.stream = capture
            Task { @MainActor in
                do {
                    try capture.addStreamOutput(self, type: .screen, sampleHandlerQueue: .main)
                    try await capture.startCapture()
                    guard !self.stopped, self.stream === capture, ContinuousClock.now < self.expires else {
                        try? await capture.stopCapture()
                        return self.stop("Screen selection expired.")
                    }
                    let publisher = Publisher(self.invitation, allowed: { true }, report: { [weak self] value in
                        DispatchQueue.main.async { [weak self] in
                            guard let self, !self.stopped else { return }
                            self.report(value)
                        }
                    }, finish: { [weak self] message in
                        DispatchQueue.main.async { [weak self] in self?.stop(message) }
                    })
                    self.publisher = publisher
                    publisher.start()
                } catch { self.stop("Unable to share the screen.") }
            }
        }
    }

    func contentSharingPicker(_ picker: SCContentSharingPicker, didCancelFor stream: SCStream?) {
        DispatchQueue.main.async { [weak self] in self?.stop("Screen sharing cancelled.") }
    }
    func contentSharingPickerStartDidFailWithError(_ error: Error) {
        DispatchQueue.main.async { [weak self] in self?.stop("Unable to show the screen picker.") }
    }
    func stream(_ stream: SCStream, didStopWithError error: Error) {
        DispatchQueue.main.async { [weak self] in self?.stop("The system ended screen sharing.") }
    }
    func streamDidBecomeInactive(_ stream: SCStream) {
        DispatchQueue.main.async { [weak self] in self?.stop("The selected screen is no longer available.") }
    }
    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen, self.stream === stream, CMSampleBufferDataIsReady(sampleBuffer) else { return }
        publisher?.submit(sampleBuffer, rotation: ._0)
    }
}
#endif
