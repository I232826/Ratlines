package org.ratlines.app

import android.content.Context
import org.json.JSONObject

/**
 * The Go engine (pkg/mobile in the Ratlines repo), loaded from
 * libratlines.so. Every call is JSON in, JSON out, as UTF-8 bytes. Some
 * calls block (prepare, enroll.wait): never call from the main thread.
 */
object Core {
    init {
        System.loadLibrary("ratlines")
    }

    @JvmStatic private external fun init(dir: ByteArray): ByteArray
    @JvmStatic private external fun call(request: ByteArray): ByteArray

    @Volatile private var ready = false

    fun ensure(ctx: Context) {
        if (!ready) synchronized(this) {
            if (!ready) {
                init(ctx.applicationContext.filesDir.absolutePath.toByteArray())
                // Seal the private keys with the Keystore before anything reads them.
                val key = Vault.dataKey(ctx.applicationContext)
                op("unlock") { put("key", android.util.Base64.encodeToString(key, android.util.Base64.NO_WRAP)) }
                key.fill(0)
                ready = true
            }
        }
    }

    class Error(message: String) : Exception(message)

    /** Runs [op]; returns its result, or throws [Error]. */
    fun op(op: String, args: JSONObject.() -> Unit = {}): Any? {
        val req = JSONObject().apply { put("op", op); args() }
        val res = JSONObject(String(call(req.toString().toByteArray()), Charsets.UTF_8))
        if (res.has("error")) throw Error(res.getString("error"))
        return if (res.has("result")) res.get("result") else null
    }

    /** The agent API (same as the desktop app's): status code and body. */
    fun api(method: String, path: String, body: JSONObject? = null): Pair<Int, Any?> {
        val r = op("api") {
            put("method", method); put("path", path)
            if (body != null) put("body", body)
        } as JSONObject
        val status = r.getInt("status")
        val b = if (r.has("body")) r.get("body") else r.optString("text", "")
        return status to b
    }
}
