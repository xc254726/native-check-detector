package com.example.nativecheck.checks

import android.content.Context
import android.content.pm.PackageManager
import com.example.nativecheck.Check
import com.example.nativecheck.Finding

/**
 * 检测 Hook / 改机 / 隐藏应用类风险框架是否安装。
 * 包名表参考社区公开整理（Chunqiu-Detector-Problem-solution 附录 A），
 * 这里只取与 Hook、Root 管理、改机相关的代表项。
 */
class RiskAppCheck : Check {
    override val id = "packages.risk"
    override val title = "Hook / 改机类应用"
    override val category = "应用"

    private val packages = listOf(
        "org.lsposed.manager",        // LSPosed
        "org.lsposed.lspatch",        // LSPatch
        "org.lsposed.lspd",           // LSPosed daemon
        "com.tsng.hidemyapplist",     // HMA
        "com.tsng.pzyhrx.hma",        // HMA (fork)
        "io.github.qauxv",            // QAuxiliary
        "com.termux",                 // Termux
        "com.sukisu.ultra",           // SukiSU
        "com.rifsxd.ksunext",         // KernelSU Next
        "com.omarea.vtools",          // Scene
        "com.sevtinge.hyperceiler",   // HyperCeiler
        "me.weishu.kernelsu",         // KernelSU
        "me.bmax.apatch",             // APatch
        "com.topjohnwu.magisk",       // Magisk
    )

    override fun run(context: Context): Finding {
        val pm = context.packageManager
        val hits = packages.filter {
            try {
                pm.getPackageInfo(it, 0) != null
            } catch (e: PackageManager.NameNotFoundException) {
                false
            }
        }
        return if (hits.isNotEmpty()) {
            Finding.fail(id, title, category, "installed: ${hits.joinToString()}")
        } else {
            Finding.pass(id, title, category)
        }
    }
}
