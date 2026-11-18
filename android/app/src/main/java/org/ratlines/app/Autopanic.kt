package org.ratlines.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.admin.DeviceAdminReceiver
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.telephony.TelephonyManager
import org.json.JSONObject

/**
 * Autopanic on the phone: feeds the engine's guard what only Android can
 * see (unlocks, SIM changes, failed unlocks) and turns its notices and
 * decisions into notifications and, when it wipes, the Keystore key going
 * too. The settings themselves come from the network's policy.
 */
object Autopanic {
    private const val CHANNEL = "autopanic"
    private const val NOTE = 3

    fun event(name: String) {
        runCatching { Core.op("autopanic.event") { put("name", name) } }
    }

    /** The user is here (unlocked): countdowns stop. */
    fun cancel() {
        runCatching { Core.op("autopanic.cancel") }
    }

    fun adminComponent(ctx: Context) = ComponentName(ctx, AdminReceiver::class.java)

    fun adminActive(ctx: Context) =
        ctx.getSystemService(android.app.admin.DevicePolicyManager::class.java).isAdminActive(adminComponent(ctx))

    /** Unlock events, while the VPN service runs. */
    fun unlockReceiver() = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_USER_PRESENT) event("unlocked")
        }
    }

    fun unlockFilter() = IntentFilter(Intent.ACTION_USER_PRESENT)

    /** SIM watching without the phone-state permission: removal, or a
     *  different carrier's SIM. (A same-carrier swap needs READ_PHONE_STATE.) */
    class SimWatch(private val ctx: Context) {
        private var last: String? = null

        fun check() {
            val tm = ctx.getSystemService(TelephonyManager::class.java) ?: return
            val now = when (tm.simState) {
                TelephonyManager.SIM_STATE_READY -> "ready:" + tm.simOperator
                TelephonyManager.SIM_STATE_ABSENT -> "absent"
                else -> return // locked, loading…: wait for a settled state
            }
            val before = last
            last = now
            if (before != null && before != now) event("sim_changed")
        }
    }

    /** Called with the engine's state: show notices; on a wipe, finish the job. */
    fun handle(ctx: Context, state: JSONObject) {
        state.optJSONObject("notice")?.let { notify(ctx, it.optString("title"), it.optString("text")) }
    }

    private fun notify(ctx: Context, title: String, text: String) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(NotificationChannel(CHANNEL, "Autopanic", NotificationManager.IMPORTANCE_HIGH))
        }
        val open = PendingIntent.getActivity(ctx, 3, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE)
        nm.notify(NOTE, Notification.Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_notify)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(open)
            .setOnlyAlertOnce(true)
            .build())
    }

    /** Counts failed unlocks (device admin, "watch login" only). */
    class AdminReceiver : DeviceAdminReceiver() {
        override fun onPasswordFailed(ctx: Context, intent: Intent, user: android.os.UserHandle) {
            Core.ensure(ctx)
            event("failed_unlock")
        }

        override fun onPasswordSucceeded(ctx: Context, intent: Intent, user: android.os.UserHandle) {
            Core.ensure(ctx)
            event("unlocked")
        }
    }
}
