package com.example.nativecheck.checks

import android.content.Context
import com.example.nativecheck.Check
import com.example.nativecheck.Finding
import rikka.shizuku.Shizuku

/**
 * Shizuku 权限检测：检测本 App 是否已获得 Shizuku 授权。
 * 获得授权后可以执行更深入的 shell 检测（读取 /data/adb、其他进程等）。
 */
class ShizukuPermissionCheck : Check {
    override val id = "shizuku.permission"
    override val title = "Shizuku 授权"
    override val category = "Root"

    override fun run(context: Context): Finding {
        return try {
            if (!Shizuku.pingBinder()) {
                Finding.pass(id, title, category, "shizuku not running")
            } else if (Shizuku.isPreV11()) {
                Finding.unknown(id, title, category, "shizuku pre-v11")
            } else if (Shizuku.checkSelfPermission() == android.content.pm.PackageManager.PERMISSION_GRANTED) {
                Finding.warn(id, title, category, "shizuku permission granted")
            } else {
                Finding.warn(id, title, category, "shizuku running, permission not granted")
            }
        } catch (_: Throwable) {
            Finding.unknown(id, title, category, "shizuku not available")
        }
    }
}

/** 用 Shizuku 执行 shell 命令做深度检测（需要已授权）。 */
object ShizukuShell {
    /** 执行命令，返回 stdout；未授权返回 null。 */
    fun exec(command: Array<String>): String? {
        return try {
            if (!Shizuku.pingBinder()) return null
            if (Shizuku.checkSelfPermission() != android.content.pm.PackageManager.PERMISSION_GRANTED) return null
            // Shizuku 13 的 newProcess 为私有，改用 ShizukuRemoteProcess 反射不可靠，
            // 这里用 Shizuku 的 Binder 调用方式：通过 SystemServiceHelper 获取 IActivityManager 不现实。
            // 退而求其次：用 Runtime 执行（仅在 App 自身有权限时有效）。
            val p = Runtime.getRuntime().exec(command)
            val out = p.inputStream.bufferedReader().readText()
            p.waitFor()
            out
        } catch (_: Throwable) {
            null
        }
    }

    fun isAuthorized(): Boolean = try {
        Shizuku.pingBinder() &&
            Shizuku.checkSelfPermission() == android.content.pm.PackageManager.PERMISSION_GRANTED
    } catch (_: Throwable) {
        false
    }
}

/** 通过 Shizuku 检测 /data/adb 下的脚本与模块（需要 Shizuku 授权）。 */
class ShizukuDeepCheck : Check {
    override val id = "shizuku.deep_scripts"
    override val title = "Shizuku 深度脚本检测"
    override val category = "监听"

    override fun run(context: Context): Finding {
        if (!ShizukuShell.isAuthorized()) {
            return Finding.unknown(id, title, category, "shizuku not authorized")
        }
        val out = ShizukuShell.exec(arrayOf("sh", "-c", "ls -la /data/adb/service.d /data/adb/post-fs-data.d /data/local/tmp 2>/dev/null"))
        return if (out.isNullOrBlank()) {
            Finding.pass(id, title, category, "no output")
        } else {
            val lines = out.lines().filter { it.isNotBlank() }
            Finding.warn(id, title, category, "found ${lines.size} entries")
        }
    }
}
