package com.example.nativecheck.checks

import android.content.Context
import android.provider.Settings
import com.example.nativecheck.Check
import com.example.nativecheck.Finding

/** 检测开发者选项与 ADB 调试开关是否开启（WARN 级，普通用户也可能开启）。 */
class DeveloperOptionsCheck : Check {
    override val id = "settings.developer"
    override val title = "开发者选项 / ADB"
    override val category = "系统"

    override fun run(context: Context): Finding {
        val resolver = context.contentResolver
        val dev = runCatching {
            Settings.Global.getInt(resolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0)
        }.getOrDefault(0)
        val adb = runCatching {
            Settings.Global.getInt(resolver, Settings.Global.ADB_ENABLED, 0)
        }.getOrDefault(0)
        val evidence = "development_settings_enabled=$dev; adb_enabled=$adb"
        return if (dev == 1 || adb == 1) {
            Finding.warn(id, title, category, evidence)
        } else {
            Finding.pass(id, title, category, evidence)
        }
    }
}
