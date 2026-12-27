package us.spillerstech.flywat.support

import android.Manifest.permission.POST_NOTIFICATIONS
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager.PERMISSION_GRANTED
import android.graphics.Color
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Bundle
import android.text.InputFilter
import android.text.InputType
import android.view.*
import android.widget.*

class MainActivity : Activity() {
    private val accent = Color.rgb(0, 92, 84)
    private lateinit var content: LinearLayout
    private var call: Call? = null
    private var pending: Call? = null
    private var displayed: Phase? = null
    private lateinit var status: TextView
    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Suppress recents previews and capture of the request itself.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(22), dp(24), dp(22), dp(24))
        }
        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.WHITE)
            addView(content)
            if (Build.VERSION.SDK_INT >= 30) setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                insets
            }
        }
        setContentView(scroll)
        open(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        open(intent)
    }

    private fun open(input: Intent) {
        val token = invitation(input.dataString, BuildConfig.ORIGIN)
        input.data = null
        setIntent(Intent(this, MainActivity::class.java))
        val existing = Call.active
        if (existing != null) attach(existing) else joinForm(token)
    }

    private fun line(message: String, size: Float = 18f) = TextView(this).apply {
        text = message
        textSize = size
        setTextColor(if (size >= 22f) accent else Color.rgb(25, 41, 51))
        setPadding(0, dp(6), 0, dp(8))
        content.addView(this)
    }

    private fun button(label: String, stop: Boolean = false, click: () -> Unit) {
        content.addView(Button(this).apply {
            text = label
            textSize = 18f
            isAllCaps = false
            minHeight = dp(58)
            setTextColor(Color.WHITE)
            setBackgroundColor(if (stop) Color.rgb(157, 30, 37) else accent)
            setOnClickListener { click() }
        }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(14) })
    }

    private fun header() {
        content.removeAllViews()
        line(applicationInfo.loadLabel(packageManager).toString(), 28f)
        line(BuildConfig.ORIGIN, 16f)
    }

    private fun joinForm(token: String?, note: String? = null) {
        displayed = null
        header()
        if (note != null) line(note, 22f)
        if (token != null) {
            line("You received a screen sharing invitation. Review who is asking before deciding.")
            button("Review request") { join("invite", token) }
            button("Use a join code instead") { joinForm(null) }
        } else {
            line("Enter the 9-digit join code from the person helping you.")
            val input = EditText(this).apply {
                hint = "9-digit join code"
                textSize = 24f
                inputType = InputType.TYPE_CLASS_NUMBER
                filters = arrayOf(InputFilter.LengthFilter(9))
                isSaveEnabled = false
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            }
            content.addView(input)
            button("Review request") {
                val digits = input.text.toString()
                if (digits.matches(Regex("[0-9]{9}"))) join("code", digits)
                else input.error = "Enter all 9 digits."
            }
        }
        line("Nothing is shared until you approve here and in Android.", 16f)
    }

    private fun join(key: String, value: String) {
        if (Call.active != null) return
        val attempt = Call(applicationContext)
        attempt.join(key, value)
        attach(attempt)
    }

    private fun attach(attempt: Call) {
        call = attempt
        attempt.update = { render(attempt) }
        render(attempt)
    }

    private fun render(attempt: Call) {
        if (attempt.phase == displayed) {
            status.text = attempt.status
            return
        }
        displayed = attempt.phase
        header()
        status = line(attempt.status, 23f)
        when (attempt.phase) {
            Phase.REVIEW -> {
                line(attempt.identity)
                line("View only for up to 2 hours. No control, sound or camera. Notifications and private details may be visible. Some protected screens appear blank.")
                line("Choose Entire screen to switch between apps. Choose one app to share only that app. Android may ask to show a Stop notification.", 16f)
                button("Share screen") {
                    pending = attempt
                    attempt.pick()
                    if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(POST_NOTIFICATIONS) != PERMISSION_GRANTED)
                        requestPermissions(arrayOf(POST_NOTIFICATIONS), 1)
                    else chooseScreen()
                }
                button("Decline", true) { attempt.end("You declined. Nothing was shared.", "decline") }
            }
            Phase.ENDED -> {
                call = null
                pending = null
                joinForm(null, attempt.status)
            }
            else -> {
                button("Stop", true) { attempt.end("You stopped the session.", cause = "button") }
                if (attempt.phase == Phase.SHARING) {
                    line("Security code\n${attempt.code}", 30f)
                    line("Compare these six digits aloud. Stop immediately if they differ.")
                    line("You can switch apps now. Stop here or from the Android sharing controls.")
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun chooseScreen() {
        if (pending?.phase != Phase.PICKING) return
        try {
            startActivityForResult(getSystemService(MediaProjectionManager::class.java)!!.createScreenCaptureIntent(), 2)
        } catch (_: Exception) {
            pending?.end("Android could not open the screen picker.")
        }
    }

    override fun onRequestPermissionsResult(code: Int, permissions: Array<out String>, results: IntArray) {
        super.onRequestPermissionsResult(code, permissions, results)
        if (code == 1) chooseScreen()
    }

    @Deprecated("Handled by the platform picker")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode != 2) return
        val attempt = pending ?: return
        pending = null
        if (attempt.phase != Phase.PICKING || attempt !== Call.active) return
        if (resultCode != RESULT_OK || data == null) {
            attempt.end("You cancelled. Nothing was shared.", "decline")
            return
        }
        try {
            startForegroundService(Intent(this, ScreenService::class.java)
                .setAction(attempt.session).putExtra("projection", data))
        } catch (_: Exception) {
            attempt.end("Android could not start the sharing service.")
        }
    }

    override fun onDestroy() {
        call?.update = null
        if (call?.phase == Phase.PICKING || isFinishing) call?.end("You closed the session.")
        super.onDestroy()
    }
}
