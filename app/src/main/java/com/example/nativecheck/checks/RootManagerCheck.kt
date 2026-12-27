package com.example.nativecheck.checks

import android.content.Context
import android.content.pm.PackageManager
import com.example.nativecheck.Check
import com.example.nativecheck.Finding

/**
 * 检测 Root 管理器（Magisk / KernelSU / APatch）是否安装。
 * 方式：包可见性 + QUERY_ALL_PACKAGES 权限，对照已知包名表。
 */
class RootManagerCheck : Check {
    override val id = "root.manager"
    override val title = "Root 管理器"
    override val category = "Root"

    private val knownPackages = listOf(
        "com.topjohnwu.magisk",          // Magisk
        "me.weishu.kernelsu",            // KernelSU 管理器（旧）
        "com.rifsxd.ksunext",            // KernelSU Next
        "me.bmax.apatch",                // APatch
        "com.sukisu.ultra",              // SukiSU
    )

    override fun run(context: Context): Finding {
        val pm = context.packageManager
        val hits = knownPackages.filter {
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
