package com.example.nativecheck.checks

import android.content.Context
import com.example.nativecheck.Check
import com.example.nativecheck.Finding
import java.io.File

/**
 * 运行过的脚本检测（「监听」分类）：
 * 不是检测「正在运行」的脚本，而是检测「曾经运行过」的脚本留下的痕迹。
 *
 * 证据来源：
 * - 脚本执行后留下的日志文件（/data/local/tmp、/data/adb 下的日志）
 * - 脚本执行标记 / 时间戳文件
 * - 历史记录（/data/local/tmp 下的 .history、执行记录）
 * - 脚本目录中脚本的修改时间（近期被修改说明执行过）
 */
object ScriptTraceHelper {
    fun exists(path: String): Boolean = runCatching { File(path).exists() }.getOrDefault(false)

    fun listFiles(dir: String): List<File> {
        return runCatching {
            val f = File(dir)
            if (!f.isDirectory) emptyList() else (f.listFiles()?.toList() ?: emptyList())
        }.getOrDefault(emptyList())
    }

    fun isLogFile(name: String): Boolean {
        val n = name.lowercase()
        return n.endsWith(".log") || n.endsWith(".txt") || n.contains("log") ||
            n.contains("history") || n.contains("trace") || n.contains("record")
    }

    /** 近期被修改（执行过）的脚本文件，默认 7 天内。 */
    fun recentlyModifiedScripts(withinMs: Long = 7L * 24 * 3600 * 1000): List<String> {
        val now = System.currentTimeMillis()
        val out = ArrayList<String>()
        val dirs = listOf(
            "/data/adb/service.d", "/data/adb/post-fs-data.d",
            "/data/local/tmp", "/data/adb/modules",
            "/system/etc/init.d", "/data/adb/init.d",
        )
        for (d in dirs) {
            for (f in listFiles(d)) {
                val name = f.name.lowercase()
                if (name.endsWith(".sh") || name.endsWith(".py") || name.endsWith(".lua") ||
                    name.endsWith(".js") || name == "service.sh" || name == "post-fs-data.sh"
                ) {
                    if (now - f.lastModified() <= withinMs) out.add(f.absolutePath)
                }
            }
        }
        return out
    }
}

/** 脚本执行日志 / 记录文件。 */
class ScriptLogCheck : Check {
    override val id = "script.trace_log"
    override val title = "脚本执行日志"
    override val category = "监听"

    private val dirs = listOf(
        "/data/local/tmp",
        "/data/adb",
        "/data/adb/modules",
        "/sdcard/Download",
    )

    override fun run(context: Context): Finding {
        val hits = ArrayList<String>()
        for (d in dirs) {
            for (f in ScriptTraceHelper.listFiles(d)) {
                if (ScriptTraceHelper.isLogFile(f.name)) hits.add(f.absolutePath)
            }
        }
        return if (hits.isEmpty()) {
            Finding.pass(id, title, category, "no script log")
        } else {
            Finding.warn(id, title, category, "logs: ${hits.take(10).joinToString()}")
        }
    }
}

/** 近期被修改的脚本（说明执行过 / 刚被写入）。 */
class ScriptModifiedCheck : Check {
    override val id = "script.trace_modified"
    override val title = "近期执行的脚本"
    override val category = "监听"

    override fun run(context: Context): Finding {
        val hits = ScriptTraceHelper.recentlyModifiedScripts()
        return if (hits.isEmpty()) {
            Finding.pass(id, title, category, "no recently modified script")
        } else {
            Finding.warn(id, title, category, "modified: ${hits.take(10).joinToString()}")
        }
    }
}

/** 脚本执行标记 / 时间戳文件。 */
class ScriptMarkerCheck : Check {
    override val id = "script.trace_marker"
    override val title = "脚本执行标记"
    override val category = "监听"

    private val markers = listOf(
        "/data/local/tmp/.executed",
        "/data/local/tmp/executed",
        "/data/adb/.executed",
        "/data/local/tmp/script_done",
        "/data/local/tmp/last_run",
        "/data/local/tmp/run.sh.done",
    )

    override fun run(context: Context): Finding {
        val hits = markers.filter { ScriptTraceHelper.exists(it) }
        return if (hits.isEmpty()) {
            Finding.pass(id, title, category, "no marker")
        } else {
            Finding.warn(id, title, category, "markers: ${hits.joinToString()}")
        }
    }
}

/** 脚本执行记录（history / 审计 / logcat 落盘文件）。 */
class ScriptHistoryCheck : Check {
    override val id = "script.trace_history"
    override val title = "脚本执行记录"
    override val category = "监听"

    private val paths = listOf(
        "/data/local/tmp/history",
        "/data/local/tmp/.history",
        "/data/adb/history",
        "/data/local/tmp/script_history",
        "/data/local/tmp/exec.log",
    )

    override fun run(context: Context): Finding {
        val hits = paths.filter { ScriptTraceHelper.exists(it) }
        return if (hits.isEmpty()) {
            Finding.pass(id, title, category, "no history")
        } else {
            Finding.warn(id, title, category, "history: ${hits.joinToString()}")
        }
    }
}
