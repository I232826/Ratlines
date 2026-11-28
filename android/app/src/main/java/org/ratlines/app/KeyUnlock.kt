package org.ratlines.app

import android.app.Activity
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal

/**
 * Unlocks the owner key on this phone (only when it holds it: its owner's
 * only device) with what Android already asks for: fingerprint, or the
 * screen lock's PIN, pattern or password. Android shows its own prompt;
 * on yes, the engine lets the key sign for a few minutes.
 */
object KeyUnlock {
    fun ask(activity: Activity, onOk: () -> Unit, onNo: (String) -> Unit = {}) {
        val b = BiometricPrompt.Builder(activity)
            .setTitle("Unlock your Ratlines key")
            .setSubtitle("To add a device, let someone in, or certify a machine")
        if (Build.VERSION.SDK_INT >= 30) {
            b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
        } else {
            @Suppress("DEPRECATION")
            b.setDeviceCredentialAllowed(true)
        }
        b.build().authenticate(CancellationSignal(), activity.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = onOk()
            override fun onAuthenticationError(code: Int, msg: CharSequence) = onNo(msg.toString())
        })
    }
}
