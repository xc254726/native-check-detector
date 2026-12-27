package com.example.nativecheck

import android.content.Context
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/** 一条远程规则。 */
data class RemoteRule(
    val type: String,
    val id: String,
    val title: String,
    val category: String,
    val values: List<String> = emptyList(),
    val key: String = "",
    val bad: List<String> = emptyList(),
    val expect: List<String> = emptyList(),
    val target: String = "",
)

data class RuleSet(val version: Int, val rules: List<RemoteRule>)

/**
 * 从域名拉取带 RSA 签名的规则文件。
 * 规则只包含数据，不包含可执行代码；签名校验失败时丢弃。
 */
object RuleStore {
    private const val MANIFEST_URL = "https://xn--yetsa.top/native-check/manifest.json"
    private const val PREFS = "native_check_rules"
    private const val KEY_RULES = "rules"
    private const val KEY_SIG = "sig"
    private const val KEY_LAST = "last_refresh"
    private const val REFRESH_TTL_MS = 10 * 60 * 1000L

    /** 内置公钥（SubjectPublicKeyInfo DER 的 Base64）。 */
    private const val PUBLIC_KEY_BASE64 =
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4VTzjeiOR7zGpvDccMdKGL+tB8wyKiu/GzFo4Tumukluxj1L09l37nSa2U460uyFIvduV3Cb6LQCLzMCZhxEUfwTt1JRIYXDJK50RJiv+xKsxQEjl/GgDBnhL0xdoZ0QryAIQa0nte/dDfSE+iwKukWe0IYLaxykhsJC5onJ5itj64xHK1xT93jNAbQ8OjEprCduv3F/5EN3y5L5uTQ5OUPWZvq22hmSUToUt8WQ48JJUGFGqVbMDG3GRF1UHzKrM4MqC7elpFF/2+dytb3k7F5Jjuhozd3wpWndSdZNuTYiQKDUmm/TAPa5IlBBT9uitohiyQznNqd0QgaPsbdrPwIDAQAB"

    fun refreshIfNeeded(context: Context) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val last = prefs.getLong(KEY_LAST, 0L)
        if (load(context) != null && System.currentTimeMillis() - last < REFRESH_TTL_MS) return
        refresh(context)
    }

    fun refresh(context: Context): Boolean {
        return try {
            val manifest = get(MANIFEST_URL).toString(Charsets.UTF_8)
            val m = JSONObject(manifest)
            val url = m.optString("url", "https://xn--yetsa.top/native-check/rules-v1.json")
            val expectedSha = m.optString("sha256", "")
            val rulesBytes = get(url)
            if (expectedSha.isNotEmpty()) {
                val actual = sha256Hex(rulesBytes)
                if (!actual.equals(expectedSha, true)) return load(context) != null
            }
            val sigText = get(url + ".sig").toString(Charsets.UTF_8).trim().trim('"')
            if (!verify(rulesBytes, sigText)) return load(context) != null

            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString(KEY_RULES, rulesBytes.toString(Charsets.UTF_8))
                .putString(KEY_SIG, sigText)
                .putLong(KEY_LAST, System.currentTimeMillis())
                .apply()
            true
        } catch (_: Throwable) {
            load(context) != null
        }
    }

    fun load(context: Context): RuleSet? {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val rulesText = prefs.getString(KEY_RULES, null) ?: return null
        val sigText = prefs.getString(KEY_SIG, null) ?: return null
        return try {
            val bytes = rulesText.toByteArray(Charsets.UTF_8)
            if (!verify(bytes, sigText)) return null
            parse(bytes.toString(Charsets.UTF_8))
        } catch (_: Throwable) {
            null
        }
    }

    private fun parse(json: String): RuleSet {
        val root = JSONObject(json)
        val arr = root.optJSONArray("rules") ?: JSONArray()
        val rules = ArrayList<RemoteRule>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            rules.add(
                RemoteRule(
                    type = o.optString("type"),
                    id = o.optString("id"),
                    title = o.optString("title"),
                    category = o.optString("category", "远程"),
                    values = o.stringList("values"),
                    key = o.optString("key"),
                    bad = o.stringList("bad"),
                    expect = o.stringList("expect"),
                    target = o.optString("target"),
                )
            )
        }
        return RuleSet(root.optInt("version", 0), rules)
    }

    private fun JSONObject.stringList(name: String): List<String> {
        val arr = optJSONArray(name) ?: return emptyList()
        val out = ArrayList<String>()
        for (i in 0 until arr.length()) out.add(arr.optString(i))
        return out
    }

    private fun get(url: String): ByteArray {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 3000
            readTimeout = 3000
            requestMethod = "GET"
            setRequestProperty("User-Agent", "NativeCheck/0.2")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) throw IllegalStateException("HTTP $code")
            return conn.inputStream.use { it.readBytes() }
        } finally {
            conn.disconnect()
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private fun verify(data: ByteArray, sigBase64: String): Boolean {
        val keyBytes = Base64.decode(PUBLIC_KEY_BASE64, Base64.DEFAULT)
        val publicKey = KeyFactory.getInstance("RSA")
            .generatePublic(X509EncodedKeySpec(keyBytes))
        val sig = Signature.getInstance("SHA256withRSA").apply {
            initVerify(publicKey)
            update(data)
        }
        return sig.verify(Base64.decode(sigBase64, Base64.DEFAULT))
    }
}

/** 把远程规则解释成 Finding，不执行任何远程代码。 */
object RuleEngine {
    fun evaluate(context: Context, set: RuleSet): List<Finding> =
        set.rules.map { rule ->
            try {
                eval(context, rule)
            } catch (t: Throwable) {
                Finding.unknown("remote.${rule.id}", rule.title, rule.category, "error: ${t.message}")
            }
        }

    private fun eval(context: Context, rule: RemoteRule): Finding {
        val id = "remote.${rule.id}"
        return when (rule.type) {
            "package" -> {
                val hits = rule.values.filter { pkg ->
                    runCatching { context.packageManager.getPackageInfo(pkg, 0) != null }
                        .getOrDefault(false)
                }
                if (hits.isNotEmpty()) {
                    Finding.warn(id, rule.title, rule.category, "installed: ${hits.joinToString()}")
                } else {
                    Finding.pass(id, rule.title, rule.category)
                }
            }

            "path", "dir" -> {
                val hits = rule.values.filter { path ->
                    runCatching { File(path).exists() }.getOrDefault(false)
                }
                if (hits.isNotEmpty()) {
                    Finding.warn(id, rule.title, rule.category, "found: ${hits.joinToString()}")
                } else {
                    Finding.pass(id, rule.title, rule.category)
                }
            }

            "prop" -> {
                val value = com.example.nativecheck.checks.Props.get(rule.key)
                val badHit = rule.bad.any { it.equals(value, true) }
                val expectMiss = rule.expect.isNotEmpty() &&
                    rule.expect.none { it.equals(value, true) }
                val evidence = "${rule.key}=$value"
                if (badHit || expectMiss) {
                    Finding.warn(id, rule.title, rule.category, evidence)
                } else {
                    Finding.pass(id, rule.title, rule.category, evidence)
                }
            }

            "string" -> {
                val text = when (rule.target) {
                    "build" -> listOf(
                        android.os.Build.FINGERPRINT, android.os.Build.MODEL,
                        android.os.Build.DEVICE, android.os.Build.PRODUCT,
                        android.os.Build.HARDWARE, android.os.Build.MANUFACTURER,
                        android.os.Build.BRAND,
                    ).joinToString(" ").lowercase()

                    else -> ""
                }
                val hits = rule.values.filter { text.contains(it.lowercase()) }
                if (hits.isNotEmpty()) {
                    Finding.warn(id, rule.title, rule.category, "hits: ${hits.joinToString()}")
                } else {
                    Finding.pass(id, rule.title, rule.category)
                }
            }

            else -> Finding.unknown(id, rule.title, rule.category, "unknown rule type: ${rule.type}")
        }
    }
}
