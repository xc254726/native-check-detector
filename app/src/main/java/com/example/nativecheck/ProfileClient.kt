package com.example.nativecheck

import android.content.Context
import android.provider.Settings
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * 设备档案：向域名查询本设备命中白名单 / 黑名单。
 * 白名单 -> 全部检测项强制为绿色；黑名单 -> 全部检测项强制为红色。
 */
enum class DeviceProfile { NORMAL, WHITE, BLACK }

object ProfileClient {
    private const val PROFILE_URL = "https://xn--yetsa.top/native-check/api/profile"

    private fun deviceId(context: Context): String {
        // 不需要任何敏感权限；ANDROID_ID 在同一设备/同一签名下稳定
        val raw = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        }.getOrDefault("")
        return if (raw.isNullOrBlank()) "unknown" else raw.lowercase()
    }

    fun fetch(context: Context): DeviceProfile {
        return try {
            val url = "$PROFILE_URL?device=${java.net.URLEncoder.encode(deviceId(context), "UTF-8")}"
            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                connectTimeout = 3000
                readTimeout = 3000
                requestMethod = "GET"
                setRequestProperty("User-Agent", "NativeCheck/0.3")
                setRequestProperty("x-device-id", deviceId(context))
            }
            try {
                if (conn.responseCode !in 200..299) return DeviceProfile.NORMAL
                val body = conn.inputStream.use { it.readBytes() }.toString(Charsets.UTF_8)
                when (JSONObject(body).optString("profile")) {
                    "white" -> DeviceProfile.WHITE
                    "black" -> DeviceProfile.BLACK
                    else -> DeviceProfile.NORMAL
                }
            } finally {
                conn.disconnect()
            }
        } catch (_: Throwable) {
            DeviceProfile.NORMAL
        }
    }
}

/** 根据白/黑名单覆盖所有检测项状态。 */
fun List<Finding>.applyProfile(profile: DeviceProfile): List<Finding> = when (profile) {
    DeviceProfile.NORMAL -> this
    DeviceProfile.WHITE -> map { it.copy(status = Status.PASS, evidence = "whitelist · ${it.evidence}") }
    DeviceProfile.BLACK -> map { it.copy(status = Status.FAIL, evidence = "blacklist · ${it.evidence}") }
}
