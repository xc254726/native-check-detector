package com.example.nativecheck.checks

import android.content.Context
import com.example.nativecheck.Check
import com.example.nativecheck.Finding
import java.io.File

/**
 * 检查 /sdcard 下常见的改机 / 工具 / 外挂残留目录。
 * 这些目录通常是 MT 管理器、模块脚本或作弊工具释放的。
 */
class SuspiciousDirsCheck : Check {
    override val id = "storage.suspicious_dirs"
    override val title = "可疑存储目录"
    override val category = "环境"

    private val dirs = listOf(
        "/sdcard/MT2",
        "/sdcard/Download/advanced",
        "/sdcard/Documents/advanced",
        "/sdcard/Android/HChai",
        "/sdcard/Android/Yume-Yunyun",
        "/sdcard/Android/naki",
        "/sdcard/Android/Clash",
        "/sdcard/fart",
        "/sdcard/weakhide.sh",
        "/sdcard/弱隐.sh",
        "/sdcard/落叶配置",
    )

    override fun run(context: Context): Finding {
        val hits = dirs.filter { runCatching { File(it).exists() }.getOrDefault(false) }
        val evidence = if (hits.isEmpty()) "no hit" else "found: ${hits.joinToString()}"
        return if (hits.isNotEmpty()) {
            Finding.warn(id, title, category, evidence)
        } else {
            Finding.pass(id, title, category, evidence)
        }
    }
}
