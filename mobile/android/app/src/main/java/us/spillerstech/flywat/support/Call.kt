package us.spillerstech.flywat.support

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.SystemClock.elapsedRealtime
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
import org.json.JSONObject
import org.webrtc.EglBase
import org.webrtc.VideoSource
import java.io.IOException
import java.util.concurrent.TimeUnit

internal enum class Phase { JOINING, REVIEW, PICKING, CONNECTING, SHARING, ENDED }

// The application owns one in-memory attempt. No credentials or projection intents
// are persisted, and no websocket or redemption request is retried.
internal class Call(private val context: Context) {
    companion object {
        var active: Call? = null
        private val client = OkHttpClient.Builder().followRedirects(false)
            .followSslRedirects(false).retryOnConnectionFailure(false)
            .callTimeout(15, TimeUnit.SECONDS).build()
    }

    private val handler = Handler(Looper.getMainLooper())
    private var socket: WebSocket? = null
    private var request: okhttp3.Call? = null
    private val limits = Limits(elapsedRealtime())
    private var ice = JSONArray()
    private var service: ScreenService? = null
    private val peer = MediaPeer(this)
    private var approved = false
    private var connecting = false
    private var live = false
    var session = ""
        private set
    @Volatile var phase = Phase.JOINING
        private set
    var identity = ""
        private set
    var code = ""
        private set
    var status = "Opening your request…"
        private set
    var update: (() -> Unit)? = null

    fun dispatch(action: () -> Unit) = later(0, action)
    fun later(delay: Long, action: () -> Unit) {
        handler.postDelayed({
            if (phase == Phase.ENDED) return@postDelayed
            if (limits.expired(elapsedRealtime())) {
                end("The time limit was reached or the server stopped responding.")
                return@postDelayed
            }
            try { action() } catch (_: Exception) { end("Could not verify this connection. Sharing stopped.") }
        }, delay)
    }

    fun join(key: String, value: String) {
        check(active == null)
        active = this
        val req = Request.Builder().url("${BuildConfig.ORIGIN}/api/support/mobile/redeem")
            .post(JSONObject().put(key, value).toString().toRequestBody("application/json".toMediaType()))
            .build()
        request = client.newCall(req).also {
            it.enqueue(object : okhttp3.Callback {
                override fun onFailure(call: okhttp3.Call, e: IOException) = lost()
                override fun onResponse(call: okhttp3.Call, response: Response) {
                    val reply = runCatching {
                        response.use {
                            if (it.isSuccessful) it.body?.string()?.let(::JSONObject) else null
                        }
                    }.getOrNull()
                    dispatch {
                        request = null
                        if (reply == null) end("This invitation could not be used. Ask for a fresh link or code.")
                        else connect(reply)
                    }
                }
            })
        }
        tick()
    }

    private fun connect(reply: JSONObject) {
        session = reply.getString("session")
        identity = reply.getString("technician") + "\n" + reply.getString("organization")
        ice = reply.getJSONArray("ice_servers")
        val req = Request.Builder().url("${BuildConfig.ORIGIN}/api/support/mobile/ws")
            .header("Authorization", "Bearer ${reply.getString("token")}").build()
        socket = client.newWebSocket(req, object : WebSocketListener() {
            override fun onMessage(webSocket: WebSocket, text: String) = dispatch {
                require(text.length <= 65536)
                receive(JSONObject(text))
            }
            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) = lost()
            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) = lost()
            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) = lost()
        })
    }

    private fun lost() = dispatch { end("The server connection was lost. Sharing stopped.") }

    private fun receive(message: JSONObject) {
        when (message.getString("type")) {
            "heartbeat" -> {
                val remaining = if (message.isNull("remaining_ms")) null else message.getLong("remaining_ms")
                limits.beat(elapsedRealtime(), remaining)
                if (limits.expired(elapsedRealtime())) end("The 2 hours are up.")
                else send("heartbeat")
            }
            "state" -> when (message.getString("state")) {
                "authorizing" -> if (phase == Phase.JOINING) {
                    phase = Phase.REVIEW
                    status = "Review the request"
                    update?.invoke()
                }
                "connecting" -> {
                    check(approved)
                    connecting = true
                }
                "connected" -> {
                    check(phase == Phase.SHARING)
                    live = true
                }
                else -> end("This request has ended.")
            }
            "signal" -> {
                check(approved && connecting)
                val data = message.getJSONObject("data")
                when {
                    data.has("commit") -> peer.offer(context, ice, data.getString("commit"))
                    data.has("sdp") -> peer.answer(data.getJSONObject("sdp"))
                    data.has("candidate") -> peer.candidate(data.getJSONObject("candidate"))
                    else -> end("Unexpected connection request.")
                }
            }
            "ended" -> end("Session ended. Your screen is private.", null)
            else -> end("The server could not complete this request.")
        }
    }

    fun pick() {
        check(phase == Phase.REVIEW)
        phase = Phase.PICKING
        status = "Choose what to share with Android."
        update?.invoke()
    }

    fun approve(owner: ScreenService) {
        check(phase == Phase.PICKING && !approved)
        service = owner
        phase = Phase.CONNECTING
        approved = true
        limits.approve(elapsedRealtime())
        send("approve")
        showTime()
    }

    fun verified(security: String, source: VideoSource, context: EglBase.Context) {
        check(phase == Phase.CONNECTING && !limits.expired(elapsedRealtime()))
        code = security
        checkNotNull(service).capture(source, context)
        phase = Phase.SHARING
        showTime()
        send("media", JSONObject().put("state", "connected"))
    }

    // Check the monotonic deadline again on the capture thread, even if UI
    // delivery is delayed while the system is waking or the app is suspended.
    fun framesAllowed() = phase == Phase.SHARING && !limits.expired(elapsedRealtime())
    private fun tick() {
        if (approved) showTime()
        later(minOf(500L, limits.remaining(elapsedRealtime()))) { tick() }
    }

    private fun showTime() {
        val seconds = (limits.remaining(elapsedRealtime()) + 999) / 1000
        val label = if (live) "Sharing live" else if (phase == Phase.SHARING) "Sharing • waiting for viewer" else "Connecting"
        status = "$label · ${seconds / 3600}:${(seconds / 60 % 60).toString().padStart(2, '0')}:${(seconds % 60).toString().padStart(2, '0')} left"
        service?.notifyStatus(status)
        update?.invoke()
    }

    fun signal(key: String, value: JSONObject) {
        check(approved && connecting)
        send("signal", JSONObject().put("data", JSONObject().put(key, value)))
    }

    private fun send(type: String, message: JSONObject = JSONObject()) {
        check(socket?.send(message.put("type", type).toString()) == true)
    }

    fun end(reason: String, event: String? = "end", cause: String? = null) {
        if (phase == Phase.ENDED) return
        phase = Phase.ENDED
        handler.removeCallbacksAndMessages(null)
        status = reason
        service?.shutdown()
        service = null
        request?.cancel()
        request = null
        socket?.let {
            if (event != null) {
                val report = JSONObject().put("type", event)
                if (event == "end" && cause != null) report.put("cause", cause)
                it.send(report.toString())
            }
            it.close(1000, null)
            handler.postDelayed({ it.cancel() }, 1500)
        }
        socket = null
        ice = JSONArray()
        peer.close()
        code = ""
        identity = ""
        session = ""
        active = null
        update?.invoke()
        update = null
    }
}
