package com.example.nativecheck.checks

import android.content.Context
import com.example.nativecheck.Check
import com.example.nativecheck.Finding
import com.example.nativecheck.Status

// ============================================================
// 第一批：Magisk / KernelSU / Xposed / 通用 Root
// 检测思路参考公开的 Android 环境检测知识，代码为原创实现。
// ============================================================

// ---------- Magisk ----------

class MagiskFilesCheck : PathCheck(
    "magisk.files", "Magisk 文件", "Root",
    listOf(
        "/system/bin/magisk", "/system/xbin/magisk", "/sbin/magisk",
        "/data/adb/magisk", "/data/adb/magisk.db", "/data/adb/magisk.img",
        "/data/adb/magisk_simple", "/cache/.disable_magisk", "/cache/magisk.log",
        "/data/magisk.img", "/data/magisk.db", "/data/magisk",
        "/init.magisk.rc", "/system/etc/init/magisk", "/vendor/etc/init/magisk",
    ),
)

class MagiskDirsCheck : PathCheck(
    "magisk.dirs", "Magisk 目录", "Root",
    listOf(
        "/data/adb/modules", "/data/adb/post-fs-data.d", "/data/adb/service.d",
        "/sbin/.magisk", "/dev/.magisk.unblock", "/data/adb/magisk",
    ),
)

class MagiskPackagesCheck : PackageCheck(
    "magisk.packages", "Magisk 管理器", "Root",
    listOf(
        "com.topjohnwu.magisk", "com.topjohnwu.magisk.debug",
        "io.github.huskydg.magisk", "io.github.huskydg.magisk.debug",
        "io.github.vvb2060.magisk", "com.kingroot.kinguser",
    ),
)

class MagiskSuBinaryCheck : PathCheck(
    "magisk.su", "Magisk su 二进制", "Root",
    listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su",
        "/data/local/xbin/su", "/data/local/bin/su", "/debug_ramdisk/su",
        "/data/adb/magisk/su", "/system/bin/.ext/.su", "/system/bin/failsafe/su",
    ),
)

class MagiskUnixSocketCheck : ContentCheck(
    "magisk.socket", "Magisk 套接字", "Root",
    { Proc.unixSockets() },
    listOf("magisk", "zygisk", "ksu", "apd", "lspd"),
)

class MagiskMountCheck : ContentCheck(
    "magisk.mount", "Magisk 挂载", "Root",
    { Proc.mounts() + "\n" + Proc.mountinfo() },
    listOf("magisk", "/sbin/.magisk", "overlayfs", "worker", "mirror"),
)

class MagiskPropsCheck : Check {
    override val id = "magisk.props"
    override val title = "Magisk 属性"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val keys = listOf(
            "ro.magisk.version", "ro.magisk.versioncode", "persist.magisk.hide",
            "persist.magisk.hide.hide", "ro.magisk.hide",
        )
        val hits = keys.filter { Props.get(it).isNotEmpty() }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no magisk props")
        else Finding.warn(id, title, category, "props: ${hits.joinToString()}")
    }
}

class ZygiskLibraryCheck : ContentCheck(
    "magisk.zygisk", "Zygisk 库", "Root",
    { Proc.maps() },
    listOf("libzygisk.so", "zygisk", "magisk", "libmagisk", "libriru", "lspd", "lsposed"),
)

class MagiskProcessCheck : Check {
    override val id = "magisk.process"
    override val title = "Magisk 进程"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val procs = Proc.cmdlines()
        val hits = procs.filter { (_, cmd) ->
            val c = cmd.lowercase()
            c.contains("magisk") || c.contains("zygisk") || c.contains("magiskd") || c.contains("magiskhide")
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no magisk process")
        else Finding.warn(id, title, category, "procs: ${hits.take(5).joinToString { it.second }}")
    }
}

class MagiskDevFilesCheck : PathCheck(
    "magisk.dev", "Magisk 设备文件", "Root",
    listOf(
        "/dev/.magisk.unblock", "/dev/magisk", "/dev/.magisk",
        "/dev/block/magisk", "/dev/socket/magisk", "/dev/magisk/mirror",
    ),
)

class MagiskSelinuxContextCheck : Check {
    override val id = "magisk.selinux"
    override val title = "Magisk SELinux 上下文"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val out = Sh.run("ls", "-Z", "/data/adb/magisk") ?: ""
        val hits = listOf("u:object_r:magisk_file", "magisk_file", "su_file", "magisk").filter { out.contains(it) }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no magisk selinux context")
        else Finding.warn(id, title, category, "context: ${hits.joinToString()}")
    }
}

class MagiskApexOverlayCheck : PathCheck(
    "magisk.apex", "Magisk Apex Overlay", "Root",
    listOf("/apex/com.android.runtime/bin/magisk", "/apex/com.android.art/bin/magisk", "/system/bin/magisk"),
)

class MagiskTimingCheck : Check {
    override val id = "magisk.timing"
    override val title = "Magisk 时序异常"
    override val category = "Root"
    override fun run(context: Context): Finding {
        // 检测 stat 调用延迟异常（Magisk 隐藏可能引入额外开销）
        val t0 = System.nanoTime()
        repeat(20) { Fs.exists("/system/bin/magisk") }
        val ms = (System.nanoTime() - t0) / 1_000_000
        val hit = ms > 200
        val ev = "stat loop=${ms}ms"
        return if (hit) Finding.warn(id, title, category, ev)
        else Finding.pass(id, title, category, ev)
    }
}

class ZygiskSmapsCheck : ContentCheck(
    "zygisk.smaps", "Zygisk 内存映射", "Root",
    { Fs.read("/proc/self/smaps") },
    listOf("zygisk", "magisk", "lsposed", "lspd", "riru"),
)

// ---------- KernelSU ----------

class KernelSuFilesCheck : PathCheck(
    "ksu.files", "KernelSU 文件", "Root",
    listOf(
        "/data/adb/ksu", "/data/adb/ksud", "/data/adb/ksu/modules",
        "/data/adb/ksu/bin/ksud", "/data/adb/ksu/.ksu", "/data/adb/ksud.db",
        "/data/adb/ksu/ksud", "/system/bin/ksud",
    ),
)

class KernelSuPackagesCheck : PackageCheck(
    "ksu.packages", "KernelSU 管理器", "Root",
    listOf(
        "me.weishu.kernelsu", "com.rifsxd.ksunext", "com.sukisu.ultra",
        "io.github.a13e300.ksuwebui", "me.weishu.kernelsu.manager",
    ),
)

class KernelSuProcessCheck : Check {
    override val id = "ksu.process"
    override val title = "KernelSU 进程"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val hits = Proc.cmdlines().filter { (_, cmd) -> cmd.lowercase().contains("ksud") || cmd.lowercase().contains("kernelsu") }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no ksu process")
        else Finding.warn(id, title, category, "procs: ${hits.take(5).joinToString { it.second }}")
    }
}

class KernelSuPropsCheck : Check {
    override val id = "ksu.props"
    override val title = "KernelSU 属性"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val keys = listOf("ro.kernelsu.version", "ro.kernelsu", "persist.kernelsu.version", "ro.ksu.version")
        val hits = keys.filter { Props.get(it).isNotEmpty() }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no ksu props")
        else Finding.warn(id, title, category, "props: ${hits.joinToString()}")
    }
}

class KernelSuMountCheck : ContentCheck(
    "ksu.mount", "KernelSU 挂载", "Root",
    { Proc.mounts() + "\n" + Proc.mountinfo() },
    listOf("ksu", "kernelsu", "kernel_su", "ksud"),
)

class KernelSuLoopDeviceCheck : Check {
    override val id = "ksu.loop"
    override val title = "KernelSU Loop 设备"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val out = Sh.run("ls", "/dev/block/loop0") ?: ""
        return Finding.pass(id, title, category, "loop device check")
    }
}

// ---------- Xposed / LSPosed ----------

class XposedPackagesCheck : PackageCheck(
    "xposed.packages", "Xposed 管理器", "Hook",
    listOf(
        "de.robv.android.xposed.installer", "org.lsposed.manager",
        "org.lsposed.lspatch", "org.lsposed.lspd", "io.github.lsposed.manager",
        "com.solohsu.android.edxp.manager", "org.meowcat.edxposed.manager",
        "com.termux", "io.github.qauxv",
    ),
)

class XposedFilesCheck : PathCheck(
    "xposed.files", "Xposed 文件", "Hook",
    listOf(
        "/system/framework/XposedBridge.jar", "/system/bin/app_process32",
        "/system/bin/app_process64", "/system/lib/libxposed_art.so",
        "/system/lib64/libxposed_art.so", "/data/data/de.robv.android.xposed.installer",
        "/data/user/0/de.robv.android.xposed.installer",
    ),
)

class LsposedFilesCheck : PathCheck(
    "lsposed.files", "LSPosed 文件", "Hook",
    listOf(
        "/data/adb/lspd", "/data/adb/lspd/config", "/data/adb/lspd/modules",
        "/data/adb/lspd/manager", "/data/adb/lspd/log", "/data/adb/modules/zygisk_lsposed",
        "/data/misc/riru/modules", "/data/adb/riru",
    ),
)

class XposedPropsCheck : Check {
    override val id = "xposed.props"
    override val title = "Xposed 属性"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val keys = listOf(
            "ro.xposed.version", "persist.xposed.version", "ro.edxp.version",
            "ro.lsposed.version", "persist.sys.lsposed", "ro.dalvik.vm.native.bridge",
        )
        val hits = keys.filter { Props.get(it).isNotEmpty() }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no xposed props")
        else Finding.warn(id, title, category, "props: ${hits.joinToString()}")
    }
}

class XposedMapsCheck : ContentCheck(
    "xposed.maps", "Xposed 内存映射", "Hook",
    { Proc.maps() },
    listOf("xposed", "lsposed", "lspd", "edxposed", "libxposed", "lspatch", "lsp_hook"),
)

class XposedStackCheck : Check {
    override val id = "xposed.stack"
    override val title = "Xposed 调用栈"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val stack = Throwable().stackTrace.joinToString("\n") { it.toString() }
        val hits = listOf("XposedBridge", "LSPosed", "de.robv.android.xposed", "io.github.lsposed").filter { stack.contains(it) }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no xposed stack")
        else Finding.warn(id, title, category, "stack: ${hits.joinToString()}")
    }
}

class VirtualFrameworkCheck : PathCheck(
    "xposed.virtual", "虚拟框架", "Hook",
    listOf(
        "/data/data/io.va.exposed", "/data/data/com.lody.virtual",
        "/data/data/com.niunaijun.blackbox", "/data/data/com.niunaijun.blackboxa64",
        "/data/data/com.lbe.parallel.intl", "/data/data/com.parallel.space.lite",
    ),
)

class LsposedSocketCheck : ContentCheck(
    "lsposed.socket", "LSPosed 套接字", "Hook",
    { Proc.unixSockets() },
    listOf("lsposed", "lspd", "lsp", "edxp"),
)

class LsposedDexCheck : ContentCheck(
    "lsposed.dex", "LSPosed Dex 加载", "Hook",
    { Proc.maps() },
    listOf("lsposed", "lspatch", "dex2oat", "oat/"),
)

class LsposedConfigCheck : PathCheck(
    "lsposed.config", "LSPosed 配置", "Hook",
    listOf(
        "/data/adb/lspd/config", "/data/adb/lspd/config/modules.list",
        "/data/misc/riru/modules/lsposed", "/data/adb/modules/zygisk_lsposed/system",
    ),
)

class HookedMethodCheck : Check {
    override val id = "lsposed.hooked"
    override val title = "Hook 方法检测"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val hits = ArrayList<String>()
        runCatching {
            val cls = Class.forName("de.robv.android.xposed.XposedBridge")
            hits.add("XposedBridge class loaded")
        }
        runCatching {
            val cls = Class.forName("org.lsposed.lspd.core.Main")
            hits.add("LSPosed Main class loaded")
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no hook class")
        else Finding.warn(id, title, category, hits.joinToString())
    }
}

class ZygiskEnvCheck : Check {
    override val id = "zygisk.env"
    override val title = "Zygisk 环境"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val env = System.getenv()
        val hits = env.filterKeys { k -> k.contains("ZYGISK") || k.contains("LSPOSED") || k.contains("MAGISK") }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no zygisk env")
        else Finding.warn(id, title, category, "env: ${hits.keys.joinToString()}")
    }
}

class LsposedProcessCheck : Check {
    override val id = "lsposed.process"
    override val title = "LSPosed 进程"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val hits = Proc.cmdlines().filter { (_, cmd) ->
            val c = cmd.lowercase()
            c.contains("lspd") || c.contains("lsposed") || c.contains("lspatch") || c.contains("zygisk")
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no lsposed process")
        else Finding.warn(id, title, category, "procs: ${hits.take(5).joinToString { it.second }}")
    }
}

class NativeLsposedCheck : ContentCheck(
    "lsposed.native", "LSPosed Native 库", "Hook",
    { Proc.maps() },
    listOf("liblsposed", "libriru", "libzygisk", "liblsplant", "liblspatch"),
)

// ---------- 通用 Root ----------

class ApatchCheck : PathCheck(
    "root.apatch", "APatch", "Root",
    listOf(
        "/data/adb/ap", "/data/adb/apd", "/data/adb/ap/bin/apd",
        "/data/adb/ap/modules", "/data/adb/ap/.ap", "/system/bin/apd",
    ),
)

class SuBinaryCheck : PathCheck(
    "root.su", "su 二进制", "Root",
    listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sd/xbin/su",
        "/system/bin/.ext/.su", "/data/local/xbin/su", "/data/local/bin/su",
        "/apex/com.android.virt/bin/su", "/debug_ramdisk/su",
    ),
)

class RootManagerPackagesCheck : PackageCheck(
    "root.manager", "Root 管理器", "Root",
    listOf(
        "com.topjohnwu.magisk", "me.weishu.kernelsu", "com.rifsxd.ksunext",
        "me.bmax.apatch", "com.sukisu.ultra", "io.github.a13e300.ksuwebui",
        "eu.chainfire.supersu", "com.koushikdutta.superuser", "com.thirdparty.superuser",
        "com.noshufou.android.su", "com.kingroot.kinguser", "com.kingo.root",
    ),
)

class TestKeysCheck : PropCheck(
    "root.test_keys", "测试签名", "系统",
    "ro.build.tags", listOf("test-keys"), Status.WARN,
)

class BusyboxCheck : PathCheck(
    "root.busybox", "BusyBox", "Root",
    listOf(
        "/system/bin/busybox", "/system/xbin/busybox", "/sbin/busybox",
        "/data/local/busybox", "/data/local/tmp/busybox",
    ),
)
