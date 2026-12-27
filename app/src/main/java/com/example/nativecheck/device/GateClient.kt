package com.example.nativecheck.device

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

private const val BASE = "https://xn--yetsa.top/native-check/api"

enum class GateStatus { NONE, PENDING, APPROVED, REJECTED, BANNED, OFFLINE }

data class GateResult(val status: GateStatus, val profile: String, val device: String)

object GateClient {
    fun hello(device: String): GateResult {
        return try {
            val url = "$BASE/hello?device=${URLEncoder.encode(device, "UTF-8")}"
            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                connectTimeout = 3000; readTimeout = 3000; requestMethod = "GET"
                setRequestProperty("User-Agent", "NativeCheck/0.4")
                setRequestProperty("x-device-id", device)
            }
            val body = conn.inputStream.use { it.readBytes() }.toString(Charsets.UTF_8)
            conn.disconnect()
            val o = JSONObject(body)
            GateResult(parseStatus(o.optString("status")), o.optString("profile", "normal"), device)
        } catch (_: Throwable) {
            GateResult(GateStatus.OFFLINE, "normal", device)
        }
    }

    fun request(device: String, model: String, info: String): Boolean = try {
        val body = JSONObject().apply {
            put("device", device); put("model", model); put("info", info)
        }.toString()
        post("$BASE/request", body, device)
        true
    } catch (_: Throwable) {
        false
    }

    fun reportHistory(
        device: String,
        model: String,
        profile: String,
        result: String,
        note: String,
    ) {
        try {
            val body = JSONObject().apply {
                put("device", device); put("model", model); put("profile", profile)
                put("result", result); put("note", note)
            }.toString()
            post("$BASE/history", body, device)
        } catch (_: Throwable) {
        }
    }

    private fun post(url: String, body: String, device: String) {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 3000; readTimeout = 3000; requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("User-Agent", "NativeCheck/0.4")
            setRequestProperty("x-device-id", device)
        }
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        conn.responseCode
        conn.disconnect()
    }

    private fun parseStatus(s: String) = when (s) {
        "approved" -> GateStatus.APPROVED
        "pending" -> GateStatus.PENDING
        "rejected" -> GateStatus.REJECTED
        "banned" -> GateStatus.BANNED
        else -> GateStatus.NONE
    }
}
