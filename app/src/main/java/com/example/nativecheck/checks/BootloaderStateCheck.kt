package com.example.nativecheck.checks

import android.content.Context
import com.example.nativecheck.Check
import com.example.nativecheck.Finding

/**
 * 读取 Bootloader / Verified Boot 状态属性。
 * 判据：unlocked / orange / 0 视为解锁（WARN 级，存在 OEM 差异）。
 */
class BootloaderStateCheck : Check {
    override val id = "bootloader.state"
    override val title = "Bootloader 状态"
    override val category = "系统"

    override fun run(context: Context): Finding {
        val evidence = buildString {
            append("flash.locked=").append(Props.get("ro.boot.flash.locked")).append("; ")
            append("verifiedbootstate=").append(Props.get("ro.boot.verifiedbootstate")).append("; ")
            append("vbmeta.device_state=").append(Props.get("ro.boot.vbmeta.device_state"))
        }
        val vbs = Props.get("ro.boot.verifiedbootstate")
        val flashLocked = Props.get("ro.boot.flash.locked")
        val deviceState = Props.get("ro.boot.vbmeta.device_state")
        val unlocked = vbs.equals("orange", true) ||
            flashLocked == "0" ||
            deviceState.equals("unlocked", true)
        return if (unlocked) {
            Finding.warn(id, title, category, evidence)
        } else {
            Finding.pass(id, title, category, evidence)
        }
    }
}
