package us.spillerstech.flywat.support

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import org.webrtc.*
import org.webrtc.PeerConnection.*
import org.webrtc.RtpTransceiver.RtpTransceiverDirection.SEND_ONLY
import org.webrtc.RtpTransceiver.RtpTransceiverInit

private fun iceServers(config: JSONArray) = (0 until config.length()).map { index ->
    val server = config.getJSONObject(index)
    val urls = server.optJSONArray("urls")?.let { array ->
        (0 until array.length()).map { array.getString(it) }
    } ?: listOf(server.getString("urls"))
    IceServer.builder(urls)
        .setUsername(server.optString("username"))
        .setPassword(server.optString("credential"))
        .createIceServer()
}

private var initialized = false

// All peer mutations run on the main handler. Never dispose WebRTC objects in a JNI callback.
internal class MediaPeer(private val call: Call) : Observer {
    private var egl: EglBase? = null
    private var factory: PeerConnectionFactory? = null
    private var pc: PeerConnection? = null
    private var track: VideoTrack? = null
    private var video: VideoSource? = null
    private val pending = mutableListOf<IceCandidate>()
    private var answering = false
    private var answered = false
    private var commitment = ""
    private var verifying = false

    fun offer(context: Context, servers: JSONArray, commit: String) {
        require(pc == null && commit.matches(Regex("[0-9a-f]{64}")))
        commitment = commit
        if (!initialized) {
            PeerConnectionFactory.initialize(
                PeerConnectionFactory.InitializationOptions.builder(context).createInitializationOptions()
            )
            initialized = true
        }
        val gl = EglBase.create().also { egl = it }
        val media = PeerConnectionFactory.builder()
            .setVideoEncoderFactory(DefaultVideoEncoderFactory(gl.eglBaseContext, false, false))
            .setVideoDecoderFactory(DefaultVideoDecoderFactory(gl.eglBaseContext))
            .createPeerConnectionFactory().also { factory = it }
        val configuration = RTCConfiguration(iceServers(servers)).apply {
            bundlePolicy = BundlePolicy.MAXBUNDLE
            rtcpMuxPolicy = RtcpMuxPolicy.REQUIRE
            sdpSemantics = SdpSemantics.UNIFIED_PLAN
            keyType = KeyType.ECDSA
        }
        val connection = checkNotNull(media.createPeerConnection(configuration, this)).also { pc = it }
        connection.setAudioRecording(false)
        connection.setAudioPlayout(false)
        val source = media.createVideoSource(true).also { video = it }
        val screen = media.createVideoTrack("screen", source).also { track = it }
        connection.addTransceiver(screen, RtpTransceiverInit(SEND_ONLY, listOf("screen")))
        connection.createOffer(Description(), MediaConstraints())
    }

    private inner class Description(private val done: () -> Unit = {}) : SdpObserver {
        override fun onCreateSuccess(offer: SessionDescription) = call.dispatch {
            check(offer.type == SessionDescription.Type.OFFER && screenSdp(offer.description, "sendonly"))
            checkNotNull(pc).setLocalDescription(Description {
                call.signal("sdp", JSONObject().put("type", "offer").put("sdp", offer.description))
            }, offer)
        }
        override fun onSetSuccess() = call.dispatch(done)
        override fun onSetFailure(error: String) = failed()
        override fun onCreateFailure(error: String) = failed()
    }

    fun answer(value: JSONObject) {
        check(!answering && value.getString("type") == "answer")
        answering = true
        val sdp = value.getString("sdp")
        require(screenSdp(sdp, "recvonly"))
        val connection = checkNotNull(pc)
        connection.setRemoteDescription(Description {
            answered = true
            pending.forEach { connection.addIceCandidate(it) }
            pending.clear()
        }, SessionDescription(SessionDescription.Type.ANSWER, sdp))
    }

    fun candidate(value: JSONObject) {
        val ice = IceCandidate(value.getString("sdpMid"), value.getInt("sdpMLineIndex"), value.getString("candidate"))
        require(ice.sdpMLineIndex == 0)
        if (answered) checkNotNull(pc).addIceCandidate(ice) else {
            check(pending.size < 64)
            pending += ice
        }
    }

    override fun onIceCandidate(ice: IceCandidate) = call.dispatch {
        if (!ice.sdp.startsWith("candidate:")) return@dispatch
        call.signal("candidate", JSONObject()
            .put("sdpMid", ice.sdpMid).put("sdpMLineIndex", ice.sdpMLineIndex).put("candidate", ice.sdp.trimEnd()))
    }

    override fun onConnectionChange(state: PeerConnectionState) = call.dispatch {
        when (state) {
            PeerConnectionState.CONNECTED -> if (!verifying) {
                verifying = true
                verify(30)
            }
            PeerConnectionState.DISCONNECTED, PeerConnectionState.FAILED, PeerConnectionState.CLOSED ->
                call.end("The screen connection stopped.")
            else -> Unit
        }
    }

    private fun verify(retries: Int) {
        val connection = checkNotNull(pc)
        connection.getStats(RTCStatsCollectorCallback { report ->
            call.dispatch {
                check(connection.connectionState() == PeerConnectionState.CONNECTED)
                val stats = report.statsMap.mapValues { Stat(it.value.type, it.value.members) }
                val code = securityCode(call.session, commitment, stats)
                if (code != null) {
                    // No capture surface exists until the negotiated DTLS identity is verified.
                    call.verified(code, checkNotNull(video), checkNotNull(egl).eglBaseContext)
                } else if (retries > 0) {
                    call.later(100) { verify(retries - 1) }
                } else {
                    call.end("Could not verify the technician’s certificate. Nothing was shared.")
                }
            }
        })
    }

    fun close() {
        pc?.dispose()
        track?.dispose()
        video?.dispose()
        factory?.dispose()
        egl?.release()
        pc = null
        factory = null
        video = null
        track = null
        egl = null
        pending.clear()
    }

    private fun failed() = call.dispatch { call.end("Could not start a secure video connection.") }
    override fun onDataChannel(channel: DataChannel) = failed()
    override fun onAddStream(stream: MediaStream) = failed()
    override fun onTrack(transceiver: RtpTransceiver) = failed()
    override fun onSignalingChange(state: SignalingState) {}
    override fun onIceConnectionChange(state: IceConnectionState) {}
    override fun onIceConnectionReceivingChange(receiving: Boolean) {}
    override fun onIceGatheringChange(state: IceGatheringState) {}
    override fun onIceCandidatesRemoved(candidates: Array<out IceCandidate>) {}
    override fun onRemoveStream(stream: MediaStream) {}
    override fun onRenegotiationNeeded() {}
}
