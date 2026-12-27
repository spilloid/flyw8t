import Combine
import SwiftUI
import ReplayKit

@main struct FlywatApp: App {
    var body: some Scene {
        WindowGroup { Support() }
    }
}

private struct BroadcastPicker: UIViewRepresentable {
    func makeUIView(context: Context) -> RPSystemBroadcastPickerView {
        let picker = RPSystemBroadcastPickerView(frame: CGRect(x: 0, y: 0, width: 64, height: 64))
        picker.preferredExtension = Server.app + ".broadcast"
        picker.showsMicrophoneButton = false
        return picker
    }
    func updateUIView(_ uiView: RPSystemBroadcastPickerView, context: Context) {}
}

private struct Support: View {
    @StateObject private var model = SupportModel()
    @Environment(\.scenePhase) private var phase
    private let tick = Timer.publish(every: 0.5, on: .main, in: .common).autoconnect()

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("Flywat").font(.largeTitle.bold())
                Text(verbatim: Server.host).foregroundStyle(.secondary)
                if !model.message.isEmpty { Text(model.message).font(.headline) }
                if let invitation = model.invitation {
                    Text(verbatim: invitation.technician).font(.title2.bold())
                    Text(verbatim: invitation.organization)
                    Text("This person can see your screen for up to two hours. They cannot control your phone. Notifications may be visible. Close anything private. Some protected screens may appear blank.")
                    Button("Share screen") { model.approve() }.buttonStyle(.borderedProminent)
                    Button("Decline", role: .cancel) { model.stop() }.buttonStyle(.bordered)
                } else if model.waiting || model.progress != nil {
                    if let progress = model.progress {
                        Text(progress.message).font(.title2.bold())
                        Text(String(format: "%d:%02d:%02d remaining", progress.seconds / 3600,
                                    progress.seconds / 60 % 60, progress.seconds % 60))
                            .font(.title.monospacedDigit())
                        if let code = progress.code {
                            Text("Read this security code aloud. Stop if it does not match.")
                            Text("\(code.prefix(3)) \(code.suffix(3))").font(.largeTitle.monospacedDigit().bold())
                        }
                        Text("You can also stop from the red sharing indicator at the top of your screen.")
                    } else if model.showBroadcastPicker {
                        Text("Tap the circle below. Select Flywat and tap Start Broadcast. Keep the microphone off. If you cancel, tap Stop here.")
                        BroadcastPicker().frame(width: 64, height: 64)
                            .background(Color.white, in: Circle())
                            .accessibilityLabel("Open iPhone broadcast picker")
                    }
                    Button("Stop", role: .destructive) { model.stop() }.buttonStyle(.borderedProminent)
                } else {
                    #if FLYWAT_CODE_ONLY
                    Text("Type the nine-digit join code from your technician.")
                    joinCodeField
                    #else
                    if model.invite == nil {
                        Text("Open the invitation on this phone or type the nine-digit join code.")
                        joinCodeField
                    } else {
                        Text("You opened an invitation. Review it to see who is asking. Nothing is shared yet.")
                        Button("Use a join code") { model.invite = nil }
                    }
                    #endif
                    Button("Review invitation") { model.review() }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.invite == nil && Policy.code(model.code) == nil)
                }
            }
            .disabled(model.busy)
            .frame(maxWidth: .infinity, alignment: .leading)
            .controlSize(.large)
            .padding(24)
        }
        .overlay { if phase != .active { Color(.systemBackground).ignoresSafeArea() } }
        .onReceive(tick) { _ in model.refresh() }
        #if !FLYWAT_CODE_ONLY
        .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
            if let url = activity.webpageURL { model.open(url) }
        }
        .onOpenURL { model.open($0) }
        #endif
    }

    private var joinCodeField: some View {
        TextField("Nine-digit join code", text: $model.code)
            .keyboardType(.numberPad).textFieldStyle(.roundedBorder)
            .font(.title2.monospacedDigit()).privacySensitive()
    }
}

@MainActor private final class SupportModel: ObservableObject {
    @Published var code = ""
    @Published var invite: String?
    @Published var busy = false
    @Published var message = ""
    @Published var invitation: Invitation?
    @Published var waiting = false
    @Published var progress: ProgressInfo?
    private var pending: Handoff?
    private var stopDisplay: (() -> Void)?
    private var reviewExpiry: Date?
    var showBroadcastPicker: Bool { pending != nil && progress == nil }

    init() {
        // A relaunched host cannot resurrect an interrupted session.
        Handoff.clear()
    }

    #if !FLYWAT_CODE_ONLY
    func open(_ url: URL) {
        guard !waiting, !busy, invitation == nil else { return }
        invite = Policy.invite(url, host: Server.host)
        code = ""
        message = invite == nil ? "Invalid link. Ask for a fresh invitation." : ""
    }

    #endif

    func review() {
        guard !waiting, !busy, invitation == nil else { return }
        let link = invite, digits = code
        busy = true
        message = "Checking invitation…"
        code = ""
        invite = nil
        Task {
            defer { busy = false }
            do {
                invitation = try await Server.redeem(invite: link, code: digits)
                reviewExpiry = Date().addingTimeInterval(240)
                message = "Review this request"
            } catch {
                message = "Could not join. Check your connection and ask for a new invitation."
            }
        }
    }

    func approve() {
        guard let invitation, !waiting else { return }
        self.invitation = nil
        reviewExpiry = nil
        message = ""
        waiting = true
        #if FLYWAT_CAPTUREKIT
        if #available(iOS 27.0, *) {
            message = "Choose the screen in the iPhone picker."
            let capture = DisplayCapture(invitation, report: { [weak self] status in
                self?.message = ""
                self?.progress = status
            }, finished: { [weak self] reason in
                self?.stopDisplay = nil
                self?.reset(reason)
            })
            stopDisplay = { capture.stop("Sharing stopped.") }
            capture.present()
            return
        }
        #endif
        let handoff = Handoff(invitation)
        pending = handoff
        do { try handoff.prepare() }
        catch {
            stop()
            message = "Unable to prepare screen sharing on this iPhone."
        }
    }

    func refresh() {
        if let until = reviewExpiry, until < Date() { stop(); message = "Request expired." }
        guard waiting, stopDisplay == nil else { return }
        if let value = Handoff.progress() {
            pending = nil
            if value.ended {
                reset(value.message)
            } else if !(0..<15).contains(Date().timeIntervalSince(value.updated)) {
                reset("Sharing stopped. The broadcast did not respond.")
            } else {
                progress = value
            }
        } else if pending?.fresh != true {
            stop()
            message = "Screen sharing cancelled. Ask for a new invitation."
        }
    }

    func stop() {
        if let stopDisplay { return stopDisplay() }
        let decline = invitation ?? pending?.invitation
        reset("Sharing stopped.")
        if let decline { Server.decline(decline) }
    }

    private func reset(_ reason: String) {
        Handoff.clear()
        pending = nil
        reviewExpiry = nil
        invitation = nil
        progress = nil
        waiting = false
        message = reason
    }
}
