package us.spillerstech.flywat.support

import android.app.*
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.Point
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.Display
import android.view.Surface
import org.webrtc.CapturerObserver
import org.webrtc.EglBase
import org.webrtc.SurfaceTextureHelper
import org.webrtc.VideoSource
import kotlin.math.roundToInt

class ScreenService : Service(), DisplayManager.DisplayListener {
    private val handler = Handler(Looper.getMainLooper())
    private val notices by lazy { getSystemService(NotificationManager::class.java)!! }
    private val displays by lazy { getSystemService(DisplayManager::class.java)!! }
    private val networks by lazy { getSystemService(ConnectivityManager::class.java)!! }
    private var call: Call? = null
    private var projection: MediaProjection? = null
    private var virtual: VirtualDisplay? = null
    private var surface: Surface? = null
    private var helper: SurfaceTextureHelper? = null
    private var observer: CapturerObserver? = null
    private var lastStatus = ""
    private val network = object : ConnectivityManager.NetworkCallback() {
        override fun onLost(network: Network) { call?.end("Network lost. Sharing stopped.") }
    }
    private val callback = object : MediaProjection.Callback() {
        override fun onStop() { call?.end("Android stopped sharing.", cause = "track-ended") }
        override fun onCapturedContentResize(width: Int, height: Int) = resize(width, height)
    }

    override fun onBind(intent: Intent?) = null

    @Suppress("DEPRECATION")
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "stop") {
            call?.end("You stopped sharing.", cause = "button")
            stopSelf()
            return START_NOT_STICKY
        }
        val attempt = Call.active
        if (attempt == null || attempt.phase != Phase.PICKING || attempt.session != intent?.action) {
            if (call == null) stopSelf()
            return START_NOT_STICKY
        }
        call = attempt
        try {
            notices.createNotificationChannel(NotificationChannel("sharing", "Screen sharing", NotificationManager.IMPORTANCE_LOW))
            startForeground(1, notification("Preparing screen sharing"), ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION)
            val result = checkNotNull(intent.getParcelableExtra<Intent>("projection"))
            projection = checkNotNull(getSystemService(MediaProjectionManager::class.java)!!
                .getMediaProjection(Activity.RESULT_OK, result))
            projection!!.registerCallback(callback, handler)
            networks.registerDefaultNetworkCallback(network, handler)
            if (Build.VERSION.SDK_INT < 34) displays.registerDisplayListener(this, handler)
            attempt.approve(this)
        } catch (_: Exception) {
            attempt.end("Android could not start screen sharing.")
            shutdown()
        }
        return START_NOT_STICKY
    }

    private fun notification(status: String): Notification {
        val immutable = PendingIntent.FLAG_IMMUTABLE
        val stop = PendingIntent.getService(this, 0, Intent(this, ScreenService::class.java).setAction("stop"), immutable)
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), immutable)
        return Notification.Builder(this, "sharing")
            .setSmallIcon(R.drawable.screen)
            .setContentTitle(applicationInfo.loadLabel(packageManager))
            .setContentText(status)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, "Stop", stop).build())
            .apply {
                if (Build.VERSION.SDK_INT >= 31) setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
            }.build()
    }

    internal fun notifyStatus(status: String) {
        if (lastStatus != status) {
            lastStatus = status
            notices.notify(1, notification(status))
        }
    }

    @Suppress("DEPRECATION")
    private fun displaySize() = Point().also { displays.getDisplay(Display.DEFAULT_DISPLAY).getRealSize(it) }

    // Resize the existing display. Android 14+ projection grants are strictly single use.
    private fun scaled(width: Int, height: Int): Point {
        require(width > 0 && height > 0)
        val scale = minOf(1.0, 1600.0 / maxOf(width, height))
        return Point((width * scale).roundToInt() and -2, (height * scale).roundToInt() and -2)
    }

    internal fun capture(source: VideoSource, context: EglBase.Context) {
        check(virtual == null)
        val dimensions = displaySize()
        val size = scaled(dimensions.x, dimensions.y)
        val texture = checkNotNull(SurfaceTextureHelper.create("Screen", context)).also { helper = it }
        texture.setTextureSize(size.x, size.y)
        surface = Surface(texture.surfaceTexture)
        virtual = checkNotNull(projection!!.createVirtualDisplay(
            "Shared screen", size.x, size.y, resources.displayMetrics.densityDpi,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR, surface, null, handler
        ))
        val output = source.capturerObserver.also { observer = it }
        output.onCapturerStarted(true)
        val owner = checkNotNull(call)
        texture.startListening { frame ->
            if (owner.framesAllowed()) output.onFrameCaptured(frame)
        }
    }

    private fun resize(width: Int, height: Int) {
        val display = virtual ?: return
        try {
            val size = scaled(width, height)
            helper!!.setTextureSize(size.x, size.y)
            display.resize(size.x, size.y, resources.displayMetrics.densityDpi)
        } catch (_: Exception) {
            call?.end("Screen size changed. Sharing stopped.")
        }
    }

    override fun onDisplayChanged(id: Int) {
        if (id == Display.DEFAULT_DISPLAY) displaySize().let { resize(it.x, it.y) }
    }
    override fun onDisplayAdded(id: Int) {}
    override fun onDisplayRemoved(id: Int) {
        if (id == Display.DEFAULT_DISPLAY) call?.end("The display disconnected.")
    }

    internal fun shutdown() {
        call = null
        runCatching { projection?.unregisterCallback(callback) }
        // Unlink the display while the projection still owns its registration.
        val display = virtual
        virtual = null
        runCatching { display?.setSurface(null) }
        runCatching { display?.release() }
        runCatching { projection?.stop() }
        projection = null
        runCatching { networks.unregisterNetworkCallback(network) }
        displays.unregisterDisplayListener(this)
        helper?.stopListening()
        surface?.release()
        surface = null
        observer?.onCapturerStopped()
        observer = null
        helper?.dispose()
        helper = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        call?.end("Android stopped sharing.", cause = "track-ended")
        super.onDestroy()
    }
}
