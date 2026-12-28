package com.example.nativecheck.checks

import android.content.Context
import com.example.nativecheck.Check
import com.example.nativecheck.Finding
import com.example.nativecheck.Status

// ============================================================
// 第二批：Luna + ExtraRoot（47 项）
// ============================================================

// ---------- LunaDetector ----------

class LsposedApiPropCheck : Check {
    override val id = "luna.lsp_api"
    override val title = "LSPosed API 属性"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val keys = listOf("persist.lsp.api", "init.svc.lspd", "ro.lsposed.version", "persist.lsp.module_list")
        val hits = keys.filter { Props.get(it).isNotEmpty() }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no lsp api prop")
        else Finding.warn(id, title, category, "props: ${hits.joinToString()}")
    }
}

class KsuDaemonCheck : Check {
    override val id = "luna.ksu_daemon"
    override val title = "KernelSU 守护进程"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val keys = listOf("init.svc.ksuud", "init.svc.ksu", "sys.init.ksuud_ready", "init.svc.kernelsu")
        val hits = keys.filter { Props.get(it).isNotEmpty() }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no ksu daemon prop")
        else Finding.warn(id, title, category, "props: ${hits.joinToString()}")
    }
}

class MagiskDaemonPropCheck : Check {
    override val id = "luna.magisk_daemon"
    override val title = "Magisk 守护进程属性"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val keys = listOf("init.svc.magiskd", "init.svc.magisk", "init.svc.magisksu")
        val hits = keys.filter { Props.get(it).isNotEmpty() }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no magisk daemon prop")
        else Finding.warn(id, title, category, "props: ${hits.joinToString()}")
    }
}

class SuInPathDirCheck : Check {
    override val id = "luna.su_path"
    override val title = "PATH 中的 su"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val path = System.getenv("PATH") ?: ""
        val hits = path.split(":").filter { dir ->
            Fs.exists("$dir/su") || Fs.exists("$dir/busybox")
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no su in PATH")
        else Finding.warn(id, title, category, "dirs: ${hits.joinToString()}")
    }
}

class ApatchProcessCheck : Check {
    override val id = "luna.apatch_proc"
    override val title = "APatch 进程"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val hits = Proc.cmdlines().filter { (_, cmd) ->
            val c = cmd.lowercase()
            c.contains("apd") || c.contains("apatch")
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no apatch process")
        else Finding.warn(id, title, category, "procs: ${hits.take(5).joinToString { it.second }}")
    }
}

class SuspiciousFileSizeCheck : Check {
    override val id = "luna.file_size"
    override val title = "可疑文件大小"
    override val category = "系统"
    override fun run(context: Context): Finding {
        // 检测 su / magisk 相关文件大小异常（0 字节或过大）
        val paths = listOf("/system/bin/su", "/system/xbin/su", "/data/adb/magisk")
        val hits = paths.filter { p ->
            runCatching { val f = java.io.File(p); f.exists() && (f.length() == 0L || f.length() > 50_000_000L) }.getOrDefault(false)
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no abnormal size")
        else Finding.warn(id, title, category, "abnormal: ${hits.joinToString()}")
    }
}

class KernelStatAnomalyCheck : Check {
    override val id = "luna.kernel_stat"
    override val title = "内核状态异常"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val ctx = Fs.read("/proc/self/attr/current").trim()
        val unix = Proc.unixSockets()
        val rootSock = listOf("su", "magisk", "zygisk", "lspd", "ksu").filter { unix.contains(it) }
        val hits = ArrayList<String>()
        if (ctx.isNotEmpty() && !ctx.startsWith("u:r:untrusted_app")) hits.add("selinux=$ctx")
        if (rootSock.isNotEmpty()) hits.add("sockets=${rootSock.joinToString()}")
        return if (hits.isEmpty()) Finding.pass(id, title, category, "normal")
        else Finding.warn(id, title, category, hits.joinToString("; "))
    }
}

class MagiskProcMountCheck : ContentCheck(
    "luna.magisk_mount", "Magisk 进程挂载", "Root",
    { Fs.read("/proc/self/mounts") },
    listOf("/sbin/.core", "magisk", "ksu"),
)

class ZygoteInjectionCheck : Check {
    override val id = "luna.zygote"
    override val title = "Zygote 注入"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val prev = Fs.read("/proc/self/attr/prev").trim()
        val ctx = Fs.read("/proc/self/attr/current").trim()
        val hits = ArrayList<String>()
        if (prev.contains("zygote")) hits.add("prev=$prev")
        if (ctx.isNotEmpty() && !ctx.startsWith("u:r:untrusted_app")) hits.add("ctx=$ctx")
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no zygote injection")
        else Finding.warn(id, title, category, hits.joinToString("; "))
    }
}

class TmpfsMountAnomalyCheck : ContentCheck(
    "luna.tmpfs", "Tmpfs 挂载异常", "系统",
    { Fs.read("/proc/self/mounts") },
    listOf("tmpfs /sbin", "tmpfs /system", "tmpfs /vendor", "tmpfs /data"),
)

class ProcScanCheck : Check {
    override val id = "luna.proc_scan"
    override val title = "进程扫描"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val hits = Proc.cmdlines().filter { (_, cmd) ->
            val c = cmd.lowercase()
            c.contains("magisk") || c.contains("zygisk") || c.contains("lsposed") ||
                c.contains("riru") || c.contains("kernelsu") || c.contains("apatch")
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no suspicious process")
        else Finding.warn(id, title, category, "procs: ${hits.take(5).joinToString { it.second }}")
    }
}

class RootFilesCheck : PathCheck(
    "luna.root_files", "Root 文件", "Root",
    listOf(
        "/system/bin/su", "/system/xbin/su", "/system/xbin/busybox",
        "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su",
        "/sbin/su", "/su/bin/su", "/su/bin/busybox", "/system/su",
        "/system/bin/.ext/.su", "/system/usr/we-need-root/su-backup",
    ),
)

class KernelVersionCheck : Check {
    override val id = "luna.kernel_version"
    override val title = "内核版本特征"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val ver = Fs.read("/proc/version")
        val cmdline = Fs.read("/proc/cmdline")
        val hits = listOf("dirty", "lineage", "cyanogen", "custom", "perf", "ksu", "apatch")
            .filter { ver.lowercase().contains(it) || cmdline.lowercase().contains(it) }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "normal kernel")
        else Finding.warn(id, title, category, "hits: ${hits.joinToString()}")
    }
}

class AttestationFileCheck : PathCheck(
    "luna.attestation", "认证文件", "系统",
    listOf("/data/local/tmp/attestation", "/data/local/tmp/keybox", "/data/local/tmp/keybox.xml"),
)

class EvilModulesCheck : Check {
    override val id = "luna.evil_modules"
    override val title = "可疑内核模块"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val libs = listOf("libmagiskinit.so", "libzygisk.so", "liblspd.so", "libriru.so",
            "librirud.so", "libksu.so", "libapatch.so", "libshamiko.so")
        val maps = Proc.maps()
        val hits = libs.filter { maps.contains(it) }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no evil module")
        else Finding.warn(id, title, category, "libs: ${hits.joinToString()}")
    }
}

class InstalledRootAppsCheck : PackageCheck(
    "luna.root_apps", "已安装 Root 应用", "Root",
    listOf(
        "com.topjohnwu.magisk", "me.weishu.kernelsu", "me.bmax.apatch",
        "eu.chainfire.supersu", "com.noshufou.android.su", "com.noshufou.android.su.elite",
        "com.koushikdutta.superuser", "com.yellowes.su",
    ),
)

class AccessibilityServicesCheck : Check {
    override val id = "luna.accessibility"
    override val title = "无障碍服务"
    override val category = "监听"
    override fun run(context: Context): Finding {
        val enabled = android.provider.Settings.Secure.getString(
            context.contentResolver, android.provider.Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ) ?: ""
        val hits = listOf("autojs", "youhu", "stardust", "mt.manager", "com.termux").filter {
            enabled.lowercase().contains(it)
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no automation service")
        else Finding.warn(id, title, category, "enabled: ${hits.joinToString()}")
    }
}

class BootloaderUnlockedCheck : Check {
    override val id = "luna.bootloader"
    override val title = "Bootloader 解锁"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val vbs = Props.get("ro.boot.verifiedbootstate")
        val locked = Props.get("ro.boot.flash.locked")
        val state = Props.get("ro.boot.vbmeta.device_state")
        val unlocked = vbs.equals("orange", true) || locked == "0" || state.equals("unlocked", true)
        val ev = "verifiedbootstate=$vbs; flash.locked=$locked; device_state=$state"
        return if (unlocked) Finding.warn(id, title, category, ev)
        else Finding.pass(id, title, category, ev)
    }
}

class VoldIsolationCheck : PropCheck(
    "luna.vold_isolation", "Vold 数据隔离", "系统",
    "persist.sys.vold_app_data_isolation", listOf("1"), Status.WARN,
)

class NativeLibraryScanCheck : ContentCheck(
    "luna.native_libs", "原生库扫描", "Root",
    { Proc.maps() },
    listOf("libmagiskinit.so", "libzygisk.so", "liblspd.so", "libriru.so", "librirud.so",
        "libksu.so", "libapatch.so", "libshamiko.so"),
)

class SensitivePackagesCheck : PackageCheck(
    "luna.sensitive_pkgs", "敏感框架应用", "Hook",
    listOf(
        "com.tsng.hidemyapplist", "com.tsng.hidemyapplist2", "me.weishu.exp",
        "io.virtualsoftware.taichi", "com.coderstory.toolkit", "org.lsposed.manager",
        "top.hookvip.pro", "io.github.hyperisland",
    ),
)

class MacAddressAnomalyCheck : Check {
    override val id = "luna.mac"
    override val title = "MAC 地址异常"
    override val category = "环境"
    override fun run(context: Context): Finding {
        val mac = Fs.read("/sys/class/net/wlan0/address").trim()
        val hits = ArrayList<String>()
        if (mac.isNotEmpty() && (mac == "02:00:00:00:00:00" || mac.startsWith("00:00"))) hits.add("wlan0=$mac")
        return if (hits.isEmpty()) Finding.pass(id, title, category, "mac=$mac")
        else Finding.warn(id, title, category, hits.joinToString())
    }
}

// ---------- ExtraRootDetector ----------

class LdPreloadCheck : Check {
    override val id = "extra.ld_preload"
    override val title = "LD_PRELOAD 注入"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val env = System.getenv("LD_PRELOAD") ?: ""
        val hits = env.split(":").filter { it.isNotEmpty() && (it.contains("/system") || it.contains("/vendor") || it.contains("/apex") || it.contains("/product")) }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no LD_PRELOAD")
        else Finding.warn(id, title, category, "preload: ${hits.joinToString()}")
    }
}

class ProcessCapabilitiesCheck : Check {
    override val id = "extra.capabilities"
    override val title = "进程能力"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val status = Proc.status()
        val cap = status.lineSequence().firstOrNull { it.startsWith("CapEff:") }?.trim() ?: ""
        return Finding.pass(id, title, category, cap.ifEmpty { "CapEff unknown" })
    }
}

class MountInfoOverlayCheck : ContentCheck(
    "extra.overlay", "Mountinfo Overlay", "Root",
    { Proc.mountinfo() },
    listOf("/data/adb/magisk", "/data/adb/ksu", "/data/adb/modules", "/@magisk", "/@ksu"),
)

class TmpfsSbinCheck : ContentCheck(
    "extra.tmpfs_sbin", "Sbin tmpfs 挂载", "Root",
    { Fs.read("/proc/mounts") },
    listOf("tmpfs /sbin"),
)

class PrivilegedProcessesCheck : Check {
    override val id = "extra.privileged"
    override val title = "特权进程"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val hits = Proc.cmdlines().filter { (_, cmd) ->
            val c = cmd.lowercase()
            c.contains("su ") || c.startsWith("su") || c.contains("magisk") || c.contains("ksud") || c.contains("apd")
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no privileged process")
        else Finding.warn(id, title, category, "procs: ${hits.take(5).joinToString { it.second }}")
    }
}

class TerminalAppsCheck : PackageCheck(
    "extra.terminal", "终端与脚本工具", "环境",
    listOf(
        "com.termux", "com.termux.api", "com.termux.boot", "jackpal.androidterm",
        "org.connectbot", "com.juicessh", "com.googlecode.android_scripting", "com.fx.dalvik",
    ),
)

class SecurityPatchAgeCheck : Check {
    override val id = "extra.patch_age"
    override val title = "安全补丁日期"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val patch = Props.get("ro.build.version.security_patch")
        val year = patch.take(4).toIntOrNull() ?: 0
        val old = year in 1..2022
        val ev = "security_patch=$patch"
        return if (old) Finding.warn(id, title, category, ev)
        else Finding.pass(id, title, category, ev)
    }
}

class OemUnlockAllowedCheck : Check {
    override val id = "extra.oem_unlock"
    override val title = "OEM 解锁允许"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val v = Props.get("sys.oem_unlock_allowed")
        val supported = Props.get("ro.oem_unlock_supported")
        val hit = v == "1"
        val ev = "oem_unlock_allowed=$v; supported=$supported"
        return if (hit) Finding.warn(id, title, category, ev)
        else Finding.pass(id, title, category, ev)
    }
}

class MockLocationCheck : Check {
    override val id = "extra.mock_location"
    override val title = "模拟位置"
    override val category = "环境"
    override fun run(context: Context): Finding {
        val v = android.provider.Settings.Secure.getString(
            context.contentResolver, "mock_location"
        ) ?: "0"
        return if (v == "1") Finding.warn(id, title, category, "mock_location=1")
        else Finding.pass(id, title, category, "mock_location=$v")
    }
}

class WirelessAdbCheck : Check {
    override val id = "extra.wireless_adb"
    override val title = "无线 ADB"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val tcp = Fs.read("/proc/net/tcp") + Fs.read("/proc/net/tcp6")
        // adb 无线调试常见端口 5555 的十六进制是 15B3
        val hit = tcp.contains(":15B3") || tcp.contains(":15B4")
        return if (hit) Finding.warn(id, title, category, "wireless adb port open")
        else Finding.pass(id, title, category, "no wireless adb")
    }
}

class ShamikoCheck : PathCheck(
    "extra.shamiko", "Shamiko / Zygisk 辅助", "Root",
    listOf(
        "/data/adb/modules/shamiko", "/data/adb/modules/zygisk_shamiko",
        "/data/adb/modules/zygiskassist", "/data/adb/modules/zygisk_assistant",
        "/data/adb/modules/rezygisk", "/data/adb/modules/play_integrity_fix",
        "/data/adb/modules/playintegrityfix", "/data/adb/modules/tricky_store",
        "/data/adb/modules/minifakebool", "/data/adb/modules/shamiko-release",
    ),
)

class HiddenBindMountCheck : ContentCheck(
    "extra.hidden_bind", "隐藏绑定挂载", "Root",
    { Proc.mountinfo() },
    listOf("/system", "/vendor", "/product", "/data/adb"),
)

class DataLocalTmpAnomalyCheck : Check {
    override val id = "extra.tmp_anomaly"
    override val title = "/data/local/tmp 异常"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val f = java.io.File("/data/local/tmp")
        val hits = ArrayList<String>()
        if (f.exists() && f.canExecute()) hits.add("executable")
        val files = Fs.list("/data/local/tmp")
        if (files.any { it.endsWith(".sh") || it.endsWith(".so") }) hits.add("scripts/libs")
        return if (hits.isEmpty()) Finding.pass(id, title, category, "normal")
        else Finding.warn(id, title, category, hits.joinToString())
    }
}

class SuspiciousToolFilesCheck : PathCheck(
    "extra.tool_files", "可疑工具文件", "Root",
    listOf(
        "/data/local/stryker", "/data/local/tmp/luckys", "/data/local/luckys",
        "/data/local/tmp/input_devices", "/data/local/tmp/HyperCeiler", "/data/local/tmp/simpleHook",
        "/data/local/tmp/DisabledAllGoogleServices", "/data/local/MIO", "/data/DNA",
        "/data/local/tmp/cleaner_starter", "/data/local/tmp/byyang", "/data/local/tmp/mount_mask",
    ),
)

class DebugRamdiskCheck : ContentCheck(
    "extra.debug_ramdisk", "debug_ramdisk 挂载", "Root",
    { Fs.read("/proc/mounts") },
    listOf("/debug_ramdisk"),
)

class MtManagerFilesCheck : PathCheck(
    "extra.mt_manager", "MT 管理器文件", "环境",
    listOf("/sdcard/MT2", "/storage/emulated/0/MT2", "/sdcard/mt2", "/storage/emulated/0/mt2"),
)

class KernelDirtySuffixCheck : Check {
    override val id = "extra.kernel_dirty"
    override val title = "内核 Dirty 后缀"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val ver = Fs.read("/proc/version").lowercase()
        return if (ver.contains("dirty")) Finding.warn(id, title, category, "kernel version contains -dirty")
        else Finding.pass(id, title, category, "kernel clean")
    }
}

class Dex2oatAnomalyCheck : PathCheck(
    "extra.dex2oat", "dex2oat 异常", "Hook",
    listOf(
        "/data/adb/lspd/dex2oat", "/data/adb/lspd/bin/dex2oat", "/data/misc/lspd/dex2oat",
        "/data/adb/modules/zygisk_lsposed/dex2oat",
    ),
)

class ScenePortCheck : PackageCheck(
    "extra.scene", "Scene 工具", "环境",
    listOf("com.omarea.vtools", "com.omarea.scene", "com.omarea.vtools.pro"),
)

class HiddenProcessGroupsCheck : Check {
    override val id = "extra.hidden_procs"
    override val title = "隐藏进程组"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val procs = Proc.cmdlines()
        val hits = procs.filter { (_, cmd) -> cmd.startsWith("/") && (cmd.contains("su") || cmd.contains("daemon") || cmd.contains("sh")) }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no hidden process")
        else Finding.warn(id, title, category, "procs: ${hits.take(5).joinToString { it.second }}")
    }
}

class NetlinkAnomalyCheck : Check {
    override val id = "extra.netlink"
    override val title = "Netlink 套接字异常"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val text = Fs.read("/proc/net/netlink")
        val lines = text.lines().filter { it.isNotBlank() }
        return if (lines.size > 100) Finding.warn(id, title, category, "netlink entries=${lines.size}")
        else Finding.pass(id, title, category, "netlink entries=${lines.size}")
    }
}

class AuditLogProcessCheck : Check {
    override val id = "extra.audit_log"
    override val title = "审计日志进程"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val hits = Proc.cmdlines().filter { (_, cmd) ->
            val c = cmd.lowercase()
            c.contains("auditd") || c.contains("logcat") || c.contains("dmesg")
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no audit process")
        else Finding.warn(id, title, category, "procs: ${hits.take(5).joinToString { it.second }}")
    }
}
