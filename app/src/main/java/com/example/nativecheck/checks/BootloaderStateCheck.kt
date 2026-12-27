package com.example.nativecheck.checks

import android.content.Context
import android.os.SystemProperties
import com.example.nativecheck.Check
import com.example.nativecheck.Finding

/**
 * 读取 Bootloader / Verified Boot 状态属性。
 * 判据：unlocked / orange / 0 视为解锁（FAIL 由调用方解释，这里给 WARN 级）。
 */
class BootloaderStateCheck : Check {
    override val id = "bootloader.state"
    override val title = "Bootloader 状态"
    override val category = "系统"

    private fun prop(name: String): String =
        runCatching { SystemProperties.get(name, "") }.getOrDefault("")

    override fun run(context: Context): Finding {
        val evidence = buildString {
            append("flash.locked=").append(prop("ro.boot.flash.locked")).append("; ")
            append("verifiedbootstate=").append(prop("ro.boot.verifiedbootstate")).append("; ")
            append("vbmeta.device_state=").append(prop("ro.boot.vbmeta.device_state"))
        }
        val vbs = prop("ro.boot.verifiedbootstate")
        val flashLocked = prop("ro.boot.flash.locked")
        val deviceState = prop("ro.boot.vbmeta.device_state")
        val unlocked = vbs.equals("orange", true) ||
            flashLocked == "0" ||
            deviceState.equals("unlocked", true)
        return if (unlocked) {
            Finding.warn(id, title, category, evidence)
        } else {
            Finding.pass(id, title, category, evidence)
        }
    }
}

/** 简单封装系统属性读取，便于测试替换。 */
object SystemProperties {
    private val getMethod by lazy {
        runCatching {
            Class.forName("android.os.SystemProperties")
                .getMethod("get", String::class.java, String::class.java)
        }.getOrNull()
    }

    fun get(key: String, def: String): String =
        getMethod?.let { m -> runCatching { m.invoke(null, key, def) as String }.getOrDefault(def) }
            ?: def
}
