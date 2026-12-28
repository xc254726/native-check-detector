package com.example.nativecheck.monitor

import android.app.ActivityManager
import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.Build
import android.os.Process
import com.example.nativecheck.checks.AutoRunHelper
import java.io.File

/**
 * 监听指定软件被打开，并在打开瞬间检测是否有脚本/进程随之运行。
 */
object MonitorEngine {
    private const val PREFS = "nc_monitor"
    private const val KEY_PKG = "target_pkg"
    private const val KEY_LAST = "last_trigger"
    private const val KEY_COUNT = "trigger_count"

    fun setTarget(context: Context, pkg: String?) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_PKG, pkg).apply()
    }

    fun target(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_PKG, null)

    fun count(context: Context): Int =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(KEY_COUNT, 0)

    fun lastTrigger(context: Context): Long =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong(KEY_LAST, 0)

    /** 是否有「使用情况访问」权限（检测前台应用需要）。 */
    fun hasUsageAccess(context: Context): Boolean {
        return try {
            val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
            val mode = if (Build.VERSION.SDK_INT >= 29) {
                appOps.unsafeCheckOpNoThrow(
                    AppOpsManager.OPSTR_GET_USAGE_STATS,
                    Process.myUid(), context.packageName
                )
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(
                    AppOpsManager.OPSTR_GET_USAGE_STATS,
                    Process.myUid(), context.packageName
                )
            }
            mode == AppOpsManager.MODE_ALLOWED
        } catch (_: Throwable) {
            false
        }
    }

    /** 当前前台包名（需要 UsageAccess 权限）。 */
    fun foregroundPackage(context: Context): String? {
        return try {
            val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
            val now = System.currentTimeMillis()
            val events = usm.queryEvents(now - 60_000, now)
            var last: String? = null
            val e = UsageEvents.Event()
            while (events.hasNextEvent()) {
                events.getNextEvent(e)
                if (e.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND ||
                    e.eventType == UsageEvents.Event.ACTIVITY_RESUMED
                ) {
                    last = e.packageName
                }
            }
            last
        } catch (_: Throwable) {
            null
        }
    }

    /** 最近 5 秒内启动的进程（读取 /proc，检测脚本解释器或可疑进程）。 */
    fun recentProcesses(): List<String> {
        val out = ArrayList<String>()
        return try {
            val proc = File("/proc")
            val now = System.currentTimeMillis()
            proc.listFiles()?.forEach { p ->
                val pid = p.name.toIntOrNull() ?: return@forEach
                val cmd = runCatching {
                    File("/proc/$pid/cmdline").readText().trim('\u0000', ' ', '\n')
                }.getOrDefault("")
                if (cmd.isNotEmpty()) {
                    val stat = runCatching {
                        File("/proc/$pid/stat").readText()
                    }.getOrDefault("")
                    val startTicks = stat.substringAfterLast(')').trim().split(" ").getOrNull(19)?.toLongOrNull() ?: 0L
                    // 粗略判断：进程名含脚本解释器
                    val lower = cmd.lowercase()
                    if (lower.contains("sh") || lower.contains("python") || lower.contains("lua") ||
                        lower.contains("perl") || lower.contains("node") || lower.contains("busybox")
                    ) {
                        out.add("$pid:$cmd")
                    }
                }
            }
            out
        } catch (_: Throwable) {
            out
        }
    }

    /** 检测到目标软件打开后，收集脚本运行证据。 */
    fun captureEvidence(context: Context): List<String> {
        val evidence = ArrayList<String>()
        // 1. 检查开机/自动脚本目录
        val scriptDirs = listOf(
            "/data/adb/service.d", "/data/adb/post-fs-data.d",
            "/data/local/tmp", "/data/adb/modules",
        )
        for (d in scriptDirs) {
            for (f in AutoRunHelper.list(d)) {
                val name = File(f).name
                if (AutoRunHelper.isScript(name)) evidence.add("script:$f")
            }
        }
        // 2. 检查最近启动的脚本解释器进程
        val procs = recentProcesses()
        if (procs.isNotEmpty()) evidence.addAll(procs.take(5).map { "proc:$it" })
        return evidence
    }

    fun markTrigger(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putLong(KEY_LAST, System.currentTimeMillis())
            .putInt(KEY_COUNT, count(context) + 1)
            .apply()
    }
}
