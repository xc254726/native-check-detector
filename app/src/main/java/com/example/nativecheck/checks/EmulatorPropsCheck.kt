package com.example.nativecheck.checks

import android.content.Context
import android.os.Build
import com.example.nativecheck.Check
import com.example.nativecheck.Finding

/** 检测更多模拟器特征：Build 属性、内核版本、常见模拟器机型。 */
class EmulatorPropsCheck : Check {
    override val id = "emulator.props"
    override val title = "模拟器属性"
    override val category = "环境"

    private val keywords = listOf(
        "goldfish", "ranchu", "qemu", "genymotion", "bluestacks",
        "nox", "ldplayer", "mumu", "vbox", "sdk_gphone",
    )

    override fun run(context: Context): Finding {
        val fields = listOf(
            "fingerprint" to Build.FINGERPRINT,
            "model" to Build.MODEL,
            "device" to Build.DEVICE,
            "product" to Build.PRODUCT,
            "hardware" to Build.HARDWARE,
            "manufacturer" to Build.MANUFACTURER,
            "brand" to Build.BRAND,
        )
        val hits = fields.filter { (_, v) ->
            keywords.any { v.lowercase().contains(it) }
        }.map { "${it.first}=${it.second}" }
        val kernel = Props.get("ro.kernel.version") + " " + runCatching {
            System.getProperty("os.version", "")
        }.getOrDefault("")
        val evidence = buildString {
            append("hits=[${hits.joinToString("; ")}]; kernel=${kernel.trim()}")
        }
        return if (hits.isNotEmpty()) {
            Finding.fail(id, title, category, evidence)
        } else {
            Finding.pass(id, title, category, evidence)
        }
    }
}
