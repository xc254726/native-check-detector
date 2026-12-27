package com.example.nativecheck.checks

import android.content.Context
import com.example.nativecheck.Check
import com.example.nativecheck.Finding

/** 检测系统是否处于可调试（eng/userdebug）构建。 */
class DebuggableCheck : Check {
    override val id = "system.debuggable"
    override val title = "可调试构建"
    override val category = "系统"

    override fun run(context: Context): Finding {
        val debuggable = Props.get("ro.debuggable")
        val secure = Props.get("ro.secure")
        val evidence = "ro.debuggable=$debuggable; ro.secure=$secure"
        return when {
            debuggable == "1" -> Finding.fail(id, title, category, evidence)
            debuggable == "0" -> Finding.pass(id, title, category, evidence)
            else -> Finding.unknown(id, title, category, evidence)
        }
    }
}
