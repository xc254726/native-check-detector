package com.example.nativecheck.device

import android.annotation.SuppressLint
import android.content.Context
import android.os.Build
import android.provider.Settings
import java.security.MessageDigest

/**
 * 32 位设备 ID：由系统 ANDROID_ID 派生（SHA-256 取前 32 位 hex）。
 * 不需要任何敏感权限；同一设备、同一签名下稳定。
 * 注意：Android 不向应用暴露指纹硬件 ID，生物识别仅用于本地身份确认。
 */
object DeviceId {
    @SuppressLint("HardwareIds")
    fun get(context: Context): String {
        val androidId = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID) ?: ""
        }.getOrDefault("")
        val seed = androidId.ifBlank { "unknown" }
        val digest = MessageDigest.getInstance("SHA-256").digest(seed.toByteArray(Charsets.UTF_8))
        return digest.take(16).joinToString("") { "%02X".format(it) }
    }

    fun model(): String = listOf(Build.BRAND, Build.MODEL, Build.DEVICE)
        .filter { it.isNotBlank() }.distinct().joinToString(" / ")

    fun info(): Map<String, String> = mapOf(
        "model" to Build.MODEL,
        "brand" to Build.BRAND,
        "device" to Build.DEVICE,
        "manufacturer" to Build.MANUFACTURER,
        "android" to Build.VERSION.RELEASE,
        "sdk" to Build.VERSION.SDK_INT.toString(),
        "fingerprint" to Build.FINGERPRINT,
    )
}
