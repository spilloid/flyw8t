package us.spillerstech.flywat.support

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64

internal fun invitation(url: String?, origin: String): String? {
    val prefix = "$origin/mobile/join#"
    if (url == null || !url.startsWith(prefix)) return null
    return url.drop(prefix.length).takeIf { it.matches(Regex("[A-Za-z0-9_-]{43}")) }
}

internal class Limits(now: Long) {
    @Volatile private var heartbeat = now
    @Volatile private var deadline = Long.MAX_VALUE

    fun approve(now: Long) {
        deadline = minOf(deadline, now + 7_200_000L)
    }

    fun beat(now: Long, remaining: Long?) {
        require(!expired(now))
        heartbeat = now
        if (remaining != null) deadline = minOf(deadline, now + remaining.coerceIn(0, 7_200_000))
    }

    fun expired(now: Long) = now - heartbeat >= 15_000 || now >= deadline
    fun remaining(now: Long) = (deadline - now).coerceAtLeast(0)
}

internal fun screenSdp(sdp: String, direction: String): Boolean {
    val lines = sdp.lineSequence().toList()
    val media = lines.filter { it.startsWith("m=") }.singleOrNull() ?: return false
    return media.startsWith("m=video ") && !media.startsWith("m=video 0 ") &&
        lines.filter { it in setOf("a=sendonly", "a=recvonly", "a=sendrecv", "a=inactive") }
            .singleOrNull() == "a=$direction"
}

internal data class Stat(val type: String, val fields: Map<String, Any>)

private fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }

// Follow only the connected transport's certificate references. Neither a signaled
// fingerprint nor an unreferenced stats entry demonstrates the DTLS identity.
internal fun securityCode(
    session: String, commitment: String, stats: Map<String, Stat>
): String? {
    val transports = stats.values.filter { it.type == "transport" }
    if (transports.isEmpty()) return null
    val transport = transports.single().fields
    if (transport["dtlsState"] != "connected") return null
    fun fingerprint(key: String): String? {
        val id = transport[key] as? String ?: return null
        val cert = stats[id] ?: return null
        require(cert.type == "certificate")
        val der = cert.fields["base64Certificate"] as? String ?: return null
        val bytes = Base64.getDecoder().decode(der)
        require(bytes.isNotEmpty())
        return digest(bytes).hex()
    }
    val tech = fingerprint("remoteCertificateId") ?: return null
    val phone = fingerprint("localCertificateId") ?: return null
    require(digest("flyw8t-sas-commit-v1|$session|$tech".toByteArray()).hex() == commitment)
    val hash = digest("flyw8t-sas-v1|$session|$tech|$phone".toByteArray())
    val digits = (ByteBuffer.wrap(hash).int.toLong() and 0xffffffffL) % 1_000_000
    return digits.toString().padStart(6, '0').chunked(3).joinToString(" ")
}
