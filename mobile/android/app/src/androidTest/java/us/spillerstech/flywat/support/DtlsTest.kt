package us.spillerstech.flywat.support

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.webrtc.*
import org.webrtc.PeerConnection.*
import java.security.MessageDigest
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit.SECONDS

// Two real DTLS peers on the same device. No projection, OS picker, input frames,
// account, external signaling, or live session is involved in this integration test.
@RunWith(AndroidJUnit4::class)
class DtlsTest {
    private class Endpoint : Observer {
        val ice = ConcurrentLinkedQueue<IceCandidate>()
        val connected = CompletableFuture<Unit>()
        override fun onIceCandidate(candidate: IceCandidate) { ice.add(candidate) }
        override fun onConnectionChange(state: PeerConnectionState) {
            if (state == PeerConnectionState.CONNECTED) connected.complete(Unit)
        }
        override fun onDataChannel(channel: DataChannel) {}
        override fun onAddStream(stream: MediaStream) {}
        override fun onSignalingChange(state: SignalingState) {}
        override fun onIceConnectionChange(state: IceConnectionState) {}
        override fun onIceConnectionReceivingChange(receiving: Boolean) {}
        override fun onIceGatheringChange(state: IceGatheringState) {}
        override fun onIceCandidatesRemoved(candidates: Array<out IceCandidate>) {}
        override fun onRemoveStream(stream: MediaStream) {}
        override fun onRenegotiationNeeded() {}
    }

    private class Description : SdpObserver {
        val result = CompletableFuture<SessionDescription?>()
        override fun onCreateSuccess(sdp: SessionDescription) { result.complete(sdp) }
        override fun onSetSuccess() { result.complete(null) }
        override fun onCreateFailure(error: String) { result.completeExceptionally(AssertionError("create failed")) }
        override fun onSetFailure(error: String) { result.completeExceptionally(AssertionError("set failed")) }
    }

    private fun step(action: (Description) -> Unit) = Description().also(action).result.get(5, SECONDS)
    private fun stats(connection: PeerConnection): Map<String, Stat> {
        val result = CompletableFuture<RTCStatsReport>()
        connection.getStats(RTCStatsCollectorCallback { result.complete(it) })
        return result.get(5, SECONDS).statsMap.mapValues { Stat(it.value.type, it.value.members) }
    }

    @Test fun realPeerCertificatesBeforeAnyFrames() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        PeerConnectionFactory.initialize(PeerConnectionFactory.InitializationOptions.builder(app).createInitializationOptions())
        val factory = PeerConnectionFactory.builder()
            .setVideoEncoderFactory(SoftwareVideoEncoderFactory())
            .setVideoDecoderFactory(SoftwareVideoDecoderFactory())
            .createPeerConnectionFactory()
        val phone = Endpoint()
        val tech = Endpoint()
        val config = RTCConfiguration(emptyList()).apply {
            bundlePolicy = BundlePolicy.MAXBUNDLE
            rtcpMuxPolicy = RtcpMuxPolicy.REQUIRE
            sdpSemantics = SdpSemantics.UNIFIED_PLAN
        }
        val sender = checkNotNull(factory.createPeerConnection(config, phone))
        val receiver = checkNotNull(factory.createPeerConnection(config, tech))
        val source = factory.createVideoSource(true)
        val track = factory.createVideoTrack("screen", source)
        try {
            sender.addTransceiver(track, RtpTransceiver.RtpTransceiverInit(
                RtpTransceiver.RtpTransceiverDirection.SEND_ONLY, listOf("screen")))
            val offer = step { sender.createOffer(it, MediaConstraints()) }!!
            assertTrue(screenSdp(offer.description, "sendonly"))
            step { sender.setLocalDescription(it, offer) }
            step { receiver.setRemoteDescription(it, offer) }
            val answer = step { receiver.createAnswer(it, MediaConstraints()) }!!
            assertTrue(screenSdp(answer.description, "recvonly"))
            step { receiver.setLocalDescription(it, answer) }
            step { sender.setRemoteDescription(it, answer) }
            for (i in 1..250) {
                phone.ice.poll()?.let { receiver.addIceCandidate(it) }
                tech.ice.poll()?.let { sender.addIceCandidate(it) }
                if (phone.connected.isDone && tech.connected.isDone) break
                Thread.sleep(50)
            }
            assertTrue("DTLS connection", phone.connected.isDone && tech.connected.isDone)
            val videoStats = stats(receiver)
            val id = videoStats.values.single { it.type == "transport" }.fields.getValue("localCertificateId") as String
            val fp = (videoStats.getValue(id).fields.getValue("fingerprint") as String).replace(":", "").lowercase()
            val commit = MessageDigest.getInstance("SHA-256").digest("flyw8t-sas-commit-v1|test|$fp".toByteArray())
                .joinToString("") { "%02x".format(it) }
            val negotiated = stats(sender)
            assertTrue("negotiated certificate", securityCode("test", commit, negotiated)?.matches(Regex("[0-9]{3} [0-9]{3}")) == true)
            assertThrows(IllegalArgumentException::class.java) { securityCode("test", "0".repeat(64), negotiated) }
        } finally {
            sender.dispose()
            receiver.dispose()
            track.dispose()
            source.dispose()
            factory.dispose()
        }
    }
}
