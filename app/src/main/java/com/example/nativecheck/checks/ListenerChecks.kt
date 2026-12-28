package com.example.nativecheck.checks

import android.content.Context
import com.example.nativecheck.Check
import com.example.nativecheck.Finding
import java.io.File

/**
 * 自动运行脚本检测（「监听」分类）：
 * 检测设备上是否存在开机自启、定时执行、自动注入的脚本或服务。
 * 常见来源：/data/adb/service.d、/data/adb/post-fs-data.d、init.d、cron、/data/local/tmp 脚本等。
 */
object AutoRunHelper {
    fun exists(path: String): Boolean = runCatching { File(path).exists() }.getOrDefault(false)

    fun list(dir: String): List<String> {
        return runCatching {
            val f = File(dir)
            if (!f.isDirectory) emptyList()
            else f.list()?.map { File(f, it).absolutePath } ?: emptyList()
        }.getOrDefault(emptyList())
    }

    fun isScript(name: String): Boolean {
        val n = name.lowercase()
        return n.endsWith(".sh") || n.endsWith(".rc") || n.endsWith(".py") ||
            n.endsWith(".lua") || n.endsWith(".js") || n.endsWith(".bin") ||
            n == "service.sh" || n == "post-fs-data.sh"
    }
}

/** 开机 / 启动阶段自动执行的脚本（Magisk / KernelSU / APatch 的 service.d、post-fs-data.d）。 */
class BootScriptCheck : Check {
    override val id = "autorun.boot_script"
    override val title = "开机自动脚本"
    override val category = "监听"

    private val dirs = listOf(
        "/data/adb/service.d",
        "/data/adb/post-fs-data.d",
        "/data/adb/modules",
        "/data/adb/ksu/service.d",
        "/data/adb/ap/service.d",
    )

    override fun run(context: Context): Finding {
        val hits = ArrayList<String>()
        for (d in dirs) {
            for (f in AutoRunHelper.list(d)) {
                val name = File(f).name
                if (AutoRunHelper.isScript(name)) hits.add(f)
            }
        }
        return if (hits.isEmpty()) {
            Finding.pass(id, title, category, "no boot script")
        } else {
            Finding.warn(id, title, category, "scripts: ${hits.take(10).joinToString()}")
        }
    }
}

/** 系统 init.d 目录中的启动脚本（部分 ROM / 模块会写入）。 */
class InitScriptCheck : Check {
    override val id = "autorun.init_d"
    override val title = "init.d 启动脚本"
    override val category = "监听"

    private val dirs = listOf(
        "/system/etc/init.d",
        "/vendor/etc/init.d",
        "/etc/init.d",
        "/data/adb/init.d",
    )

    override fun run(context: Context): Finding {
        val hits = dirs.flatMap { AutoRunHelper.list(it) }
        return if (hits.isEmpty()) {
            Finding.pass(id, title, category, "no init.d script")
        } else {
            Finding.warn(id, title, category, "scripts: ${hits.take(10).joinToString()}")
        }
    }
}

/** /data/local/tmp 中的可执行脚本（自动运行工具的常见落点）。 */
class TmpScriptCheck : Check {
    override val id = "autorun.tmp_script"
    override val title = "临时目录脚本"
    override val category = "监听"

    private val dir = "/data/local/tmp"

    override fun run(context: Context): Finding {
        val files = AutoRunHelper.list(dir)
        val hits = files.filter { AutoRunHelper.isScript(File(it).name) }
        return if (hits.isEmpty()) {
            Finding.pass(id, title, category, "no script in $dir")
        } else {
            Finding.warn(id, title, category, "scripts: ${hits.take(10).joinToString()}")
        }
    }
}

/** 定时任务 / cron 相关脚本。 */
class CronScriptCheck : Check {
    override val id = "autorun.cron"
    override val title = "定时任务"
    override val category = "监听"

    private val paths = listOf(
        "/data/adb/cron",
        "/data/adb/crontab",
        "/data/cron",
        "/system/bin/crontab",
        "/data/local/tmp/cron",
    )

    override fun run(context: Context): Finding {
        val hits = paths.filter { AutoRunHelper.exists(it) }
        return if (hits.isEmpty()) {
            Finding.pass(id, title, category, "no cron task")
        } else {
            Finding.warn(id, title, category, "found: ${hits.joinToString()}")
        }
    }
}

/** 自动运行的 hook / 注入脚本（LSPosed、Zygisk 模块的脚本部分）。 */
class HookScriptCheck : Check {
    override val id = "autorun.hook_script"
    override val title = "Hook 自动脚本"
    override val category = "监听"

    private val paths = listOf(
        "/data/adb/modules",
        "/data/adb/lspd",
        "/data/adb/zygisk",
        "/data/local/tmp/hook.sh",
        "/data/local/tmp/auto.sh",
    )

    override fun run(context: Context): Finding {
        val hits = paths.filter { AutoRunHelper.exists(it) }
        return if (hits.isEmpty()) {
            Finding.pass(id, title, category, "no hook script")
        } else {
            Finding.warn(id, title, category, "found: ${hits.joinToString()}")
        }
    }
}
