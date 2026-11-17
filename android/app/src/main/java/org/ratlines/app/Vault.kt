package org.ratlines.app

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The key that seals this phone's private keys on disk (see Go's
 * pkg/secretfile). A random 32-byte data key, kept on disk only wrapped
 * by an AES key that lives in the Android Keystore — in StrongBox where
 * the phone has one — and can't be exported. Deleting that Keystore key
 * makes the sealed key files unreadable everywhere at once.
 */
object Vault {
    private const val ALIAS = "ratlines-data-key"
    private const val WRAPPED = "vault.wrapped"

    private fun keystore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun wrappingKey(): SecretKey {
        (keystore().getKey(ALIAS, null) as? SecretKey)?.let { return it }
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .apply { if (strongBox && Build.VERSION.SDK_INT >= 28) setIsStrongBoxBacked(true) }
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        return try {
            gen.init(spec(strongBox = true)); gen.generateKey()
        } catch (e: StrongBoxUnavailableException) {
            gen.init(spec(strongBox = false)); gen.generateKey()
        }
    }

    /** The data key, creating it (and the Keystore key) on first use. */
    fun dataKey(ctx: Context): ByteArray {
        val f = File(ctx.filesDir, WRAPPED)
        val key = wrappingKey()
        if (f.exists()) {
            val blob = f.readBytes()
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob, 0, 12))
            return c.doFinal(blob, 12, blob.size - 12)
        }
        val data = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key)
        val tmp = File(ctx.filesDir, "$WRAPPED.tmp")
        tmp.writeBytes(c.iv + c.doFinal(data))
        tmp.renameTo(f)
        return data
    }

    /** Destroys the Keystore key and the wrapped data key. */
    fun destroy(ctx: Context) {
        runCatching { keystore().deleteEntry(ALIAS) }
        File(ctx.filesDir, WRAPPED).delete()
    }

    /** Whether the Keystore key lives in StrongBox (a separate secure chip). */
    fun strongBox(): Boolean = runCatching {
        val key = keystore().getKey(ALIAS, null) as SecretKey
        val info = javax.crypto.SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
            .getKeySpec(key, android.security.keystore.KeyInfo::class.java) as android.security.keystore.KeyInfo
        if (Build.VERSION.SDK_INT >= 31) info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX else false
    }.getOrDefault(false)
}
