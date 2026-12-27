package com.example.nativecheck.checks

import android.content.Context
import com.example.nativecheck.Check
import com.example.nativecheck.Finding

/**
 * 检测设备是否处于「启动状态异常」：
 * - 有 OTA 锁定状态的设备，ro.secureboot.lockstate 应为 locked；
 * - ro.boot.vbmeta.digest 全 0 通常表示解锁设备。
 */
class BootStateCheck : Check {
    override val id = "boot.state"
    override val title = "启动状态"
    override val category = "系统"

    override fun run(context: Context): Finding {
        val lockstate = Props.get("ro.secureboot.lockstate")
        val digest = Props.get("ro.boot.vbmeta.digest")
        val evidence = "secureboot.lockstate=$lockstate; vbmeta.digest=${digest.take(16)}"
        val bad = lockstate.equals("unlocked", true) ||
            (digest.isNotEmpty() && digest.all { it == '0' })
        return if (bad) {
            Finding.warn(id, title, category, evidence)
        } else {
            Finding.pass(id, title, category, evidence)
        }
    }
}
