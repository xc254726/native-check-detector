package com.example.nativecheck.checks

import android.content.Context
import com.example.nativecheck.Check
import com.example.nativecheck.Finding
import java.io.File

/**
 * 检测 SELinux 状态： enforcing 与否。
 * 判据：/sys/fs/selinux/enforce 内容非 "1" 即异常（很多隐藏框架会把它置 0 或 permissive）。
 */
class SelinuxCheck : Check {
    override val id = "selinux.enforce"
    override val title = "SELinux 状态"
    override val category = "系统"

    override fun run(context: Context): Finding {
        val enforceFile = File("/sys/fs/selinux/enforce")
        if (!enforceFile.canRead()) {
            return Finding.unknown(id, title, category, "/sys/fs/selinux/enforce not readable")
        }
        val value = runCatching { enforceFile.readText().trim() }.getOrDefault("")
        return when (value) {
            "1" -> Finding.pass(id, title, category, "enforce=1")
            "0" -> Finding.fail(id, title, category, "enforce=0 (permissive)")
            else -> Finding.unknown(id, title, category, "enforce=$value")
        }
    }
}
