package com.example.nativecheck.checks

import android.content.Context
import com.example.nativecheck.Check
import com.example.nativecheck.Finding

/** 检测 ADB 认证是否被关闭（ro.adb.secure=0 表示无需授权即可调试）。 */
class AdbSecureCheck : Check {
    override val id = "system.adb_secure"
    override val title = "ADB 认证"
    override val category = "系统"

    override fun run(context: Context): Finding {
        val value = Props.get("ro.adb.secure")
        val evidence = "ro.adb.secure=$value"
        return when (value) {
            "1" -> Finding.pass(id, title, category, evidence)
            "0" -> Finding.warn(id, title, category, evidence)
            else -> Finding.unknown(id, title, category, evidence)
        }
    }
}
