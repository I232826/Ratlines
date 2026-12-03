package org.ratlines.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import org.json.JSONArray

/** A co-owned machine's seal is broken or in doubt: its other co-owners are
 *  told, once for each alert (the engine leaves out what this owner caused). */
object SealAlerts {
    private const val CHANNEL = "seal"

    fun check(ctx: Context) {
        val (code, body) = Core.api("GET", "/coown")
        val machines = body as? JSONArray
        if (code != 200 || machines == null) return
        val prefs = ctx.getSharedPreferences("seal", Context.MODE_PRIVATE)
        val told = prefs.getStringSet("told", emptySet())!!.toMutableSet()
        val nm = ctx.getSystemService(NotificationManager::class.java)
        for (i in 0 until machines.length()) {
            val m = machines.getJSONObject(i)
            val alerts = m.optJSONArray("alerts") ?: continue
            for (j in 0 until alerts.length()) {
                val a = alerts.getJSONObject(j)
                val id = a.optString("id")
                if (id.isEmpty() || !told.add(id)) continue
                if (nm.getNotificationChannel(CHANNEL) == null) {
                    nm.createNotificationChannel(NotificationChannel(CHANNEL, "Seals of co-owned machines", NotificationManager.IMPORTANCE_HIGH))
                }
                val open = PendingIntent.getActivity(ctx, 4, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE)
                nm.notify(id.hashCode(), Notification.Builder(ctx, CHANNEL)
                    .setSmallIcon(R.drawable.ic_notify)
                    .setContentTitle(m.optString("device") + ": the seal")
                    .setContentText(a.optString("what"))
                    .setStyle(Notification.BigTextStyle().bigText(a.optString("what")))
                    .setContentIntent(open)
                    .build())
            }
        }
        prefs.edit().putStringSet("told", told.toList().takeLast(500).toSet()).apply()
    }
}
