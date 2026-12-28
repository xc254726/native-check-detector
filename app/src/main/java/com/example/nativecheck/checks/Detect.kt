package com.example.nativecheck.checks

import android.content.Context
import android.content.pm.PackageManager
import com.example.nativecheck.Check
import com.example.nativecheck.Finding
import com.example.nativecheck.Status
import java.io.File
import java.util.concurrent.TimeUnit

/** 文件系统读取辅助。 */
object Fs {
    fun exists(path: String): Boolean = runCatching { File(path).exists() }.getOrDefault(false)

    fun read(path: String): String = runCatching { File(path).readText() }.getOrDefault("")

    fun list(dir: String): List<String> = runCatching {
        val f = File(dir)
        if (!f.isDirectory) emptyList() else (f.list()?.toList() ?: emptyList())
    }.getOrDefault(emptyList())

    fun listPaths(dir: String): List<String> =
        list(dir).map { File(dir, it).absolutePath }
}

/** 命令执行辅助（普通权限下只能执行自己的命令；su 需要 root）。 */
object Sh {
    fun run(vararg cmd: String): String? {
        return try {
            val p = ProcessBuilder(*cmd).redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            p.waitFor(3, TimeUnit.SECONDS)
            out
        } catch (_: Throwable) {
            null
        }
    }

    fun sh(script: String): String? = run("sh", "-c", script)

    fun su(script: String): String? = run("su", "-c", script)
}

/** 进程 / 内核信息读取。 */
object Proc {
    fun cmdlines(): List<Pair<Int, String>> {
        val out = ArrayList<Pair<Int, String>>()
        runCatching {
            File("/proc").listFiles()?.forEach { p ->
                val pid = p.name.toIntOrNull() ?: return@forEach
                val cmd = runCatching {
                    File("/proc/$pid/cmdline").readText().trim('\u0000', ' ', '\n')
                }.getOrDefault("")
                if (cmd.isNotEmpty()) out.add(pid to cmd)
            }
        }
        return out
    }

    fun status(): String = Fs.read("/proc/self/status")
    fun maps(): String = Fs.read("/proc/self/maps")
    fun mountinfo(): String = Fs.read("/proc/self/mountinfo")
    fun mounts(): String = Fs.read("/proc/mounts")
    fun unixSockets(): String = Fs.read("/proc/net/unix")
    fun modules(): String = Fs.read("/proc/modules")

    fun tracerPid(): Int =
        status().lineSequence().firstOrNull { it.startsWith("TracerPid:") }
            ?.substringAfter(":")?.trim()?.toIntOrNull() ?: 0

    fun tcpPortOpen(port: Int): Boolean = try {
        java.net.Socket().use {
            it.connect(java.net.InetSocketAddress("127.0.0.1", port), 300)
            true
        }
    } catch (_: Throwable) {
        false
    }
}

/** 包名查询辅助。 */
object Pkgs {
    fun installed(context: Context, names: List<String>): List<String> {
        val pm = context.packageManager
        return names.filter {
            runCatching { pm.getPackageInfo(it, 0) != null }.getOrDefault(false)
        }
    }
}

// ===== 通用检测基类 =====

/** 路径存在性检测。 */
abstract class PathCheck(
    override val id: String,
    override val title: String,
    override val category: String,
    private val paths: List<String>,
    private val level: Status = Status.WARN,
) : Check {
    override fun run(context: Context): Finding {
        val hits = paths.filter { Fs.exists(it) }
        return if (hits.isEmpty()) {
            Finding.pass(id, title, category, "no hit")
        } else {
            Finding(id, title, level, "found: ${hits.joinToString()}", category)
        }
    }
}

/** 包名检测。 */
abstract class PackageCheck(
    override val id: String,
    override val title: String,
    override val category: String,
    private val packages: List<String>,
    private val level: Status = Status.WARN,
) : Check {
    override fun run(context: Context): Finding {
        val hits = Pkgs.installed(context, packages)
        return if (hits.isEmpty()) {
            Finding.pass(id, title, category, "not installed")
        } else {
            Finding(id, title, level, "installed: ${hits.joinToString()}", category)
        }
    }
}

/** 系统属性检测。 */
abstract class PropCheck(
    override val id: String,
    override val title: String,
    override val category: String,
    private val key: String,
    private val badValues: List<String> = emptyList(),
    private val level: Status = Status.WARN,
    private val anyValue: Boolean = false,
) : Check {
    override fun run(context: Context): Finding {
        val v = Props.get(key)
        val hit = if (anyValue) v.isNotEmpty() else badValues.any { it.equals(v, true) }
        val evidence = "$key=$v"
        return if (hit) {
            Finding(id, title, level, evidence, category)
        } else {
            Finding.pass(id, title, category, evidence)
        }
    }
}

/** 文本内容关键词检测（maps / mountinfo / /proc/net/unix 等）。 */
abstract class ContentCheck(
    override val id: String,
    override val title: String,
    override val category: String,
    private val source: () -> String,
    private val keywords: List<String>,
    private val level: Status = Status.WARN,
) : Check {
    override fun run(context: Context): Finding {
        val text = source().lowercase()
        val hits = keywords.filter { text.contains(it.lowercase()) }
        return if (hits.isEmpty()) {
            Finding.pass(id, title, category, "no hit")
        } else {
            Finding(id, title, level, "matched: ${hits.joinToString()}", category)
        }
    }
}
