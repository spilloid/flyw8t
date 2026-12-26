package us.spillerstech.flywat.support

import org.junit.Assert.*
import org.junit.Test

class ProtocolTest {
    private val commitment = "e9f756aed459afeaded39ed7bca101f0b4c9635ac42ad1a6fa3f9dfece37e3a0"
    private val transport = Stat("transport", mapOf("dtlsState" to "connected",
        "localCertificateId" to "phone", "remoteCertificateId" to "tech"))
    private val stats = mapOf("peer" to transport,
        "tech" to Stat("certificate", mapOf("base64Certificate" to "dGVjaA==")),
        "phone" to Stat("certificate", mapOf("base64Certificate" to "cGhvbmU=")))

    @Test fun negotiatedCertificatesDetermineTheDigits() {
        assertEquals("764 046", securityCode("pilot", commitment, stats))
    }

    @Test fun unreferencedCertificateAndClaimDoNotCount() {
        assertNull(securityCode("pilot", commitment, stats - "peer"))
        assertNull(securityCode("pilot", commitment, stats + ("tech" to
            Stat("certificate", mapOf("fingerprint" to "not-a-certificate")))))
        assertThrows(IllegalArgumentException::class.java) {
            securityCode("pilot", commitment, stats + ("tech" to stats.getValue("phone")))
        }
    }

    @Test fun multipleTransportsFailClosed() {
        assertThrows(IllegalArgumentException::class.java) {
            securityCode("pilot", commitment, stats + ("second" to transport))
        }
    }

    @Test fun sessionBindingCannotBeReplayed() {
        assertThrows(IllegalArgumentException::class.java) { securityCode("other", commitment, stats) }
    }

    @Test fun noSecondMediaOrReverseDirection() {
        val video = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=sendonly\r\n"
        assertTrue(screenSdp(video, "sendonly"))
        assertFalse(screenSdp(video, "recvonly"))
        assertFalse(screenSdp(video + "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "sendonly"))
        assertFalse(screenSdp(video + video, "sendonly"))
        assertFalse(screenSdp(video.replace("video", "audio"), "sendonly"))
    }

    @Test fun exactOriginAndFragmentOnly() {
        val origin = "https://example.org"
        val token = "_".repeat(43)
        assertEquals(token, invitation("$origin/mobile/join#$token", origin))
        assertNull(invitation("$origin/mobile/join?$token", origin))
        assertNull(invitation("$origin.invalid/mobile/join#$token", origin))
        assertNull(invitation("$origin/mobile/join#${token}a", origin))
        assertNull(invitation("$origin/mobile", origin))
    }

    @Test fun silenceCannotResume() {
        val limits = Limits(100)
        assertFalse(limits.expired(15099))
        assertTrue(limits.expired(15100))
        assertThrows(IllegalArgumentException::class.java) { limits.beat(15101, 7_200_000) }
    }

    @Test fun deadlineOnlyShortens() {
        val limits = Limits(100)
        limits.approve(500)
        for (i in 1..720) limits.beat(i * 10000L, 7_200_000)
        limits.approve(7_200_000)
        assertFalse(limits.expired(7_200_499))
        assertTrue(limits.expired(7_200_500))
        limits.beat(7_200_100, 10)
        assertTrue(limits.expired(7_200_110))
    }
}
