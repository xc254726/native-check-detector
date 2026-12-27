package com.example.nativecheck.checks

import android.content.Context
import com.example.nativecheck.Check
import com.example.nativecheck.Finding
import java.io.File

/**
 * 检测常见路径下的 su 二进制。
 * 注意：普通应用无法读取 /system 等路径时 access() 返回不可判定，
 * 因此存在 ≠ FAIL 噪声；这里用“文件可确认存在”作为判据。
 */
class SuBinaryCheck : Check {
    override val id = "su.binary"
    override val title = "SU 二进制"
    override val category = "Root"

    private val paths = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system/sd/xbin/su",
        "/system/bin/.ext/.su",
        "/data/local/xbin/su",
        "/data/local/bin/su",
        "/apex/com.android.virt/bin/su",
        "/debug_ramdisk/su",
        "/data/adb/ksu/bin/su",
        "/data/adb/ap/bin/su",
        "/data/adb/magisk/su",
        "/system/bin/failsafe/su",
        "/system/bin/su.real",
        "/system/xbin/su.real",
    )

    override fun run(context: Context): Finding {
        val hits = paths.filter { runCatching { File(it).exists() }.getOrDefault(false) }
        return if (hits.isNotEmpty()) {
            Finding.warn(id, title, category, "found: ${hits.joinToString()}")
        } else {
            Finding.pass(id, title, category)
        }
    }
}
