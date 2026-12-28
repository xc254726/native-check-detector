package com.example.nativecheck.checks

import android.content.Context
import android.content.Intent
import com.example.nativecheck.Check
import com.example.nativecheck.Finding
import com.example.nativecheck.Status

// ============================================================
// 第三批：AdvancedRoot + Reveny + Ruru + RikkaX + SystemIntegrity + Hunter + RootBeer
// ============================================================

// ---------- AdvancedRootDetector ----------

class SuCommandExecCheck : Check {
    override val id = "adv.su_exec"
    override val title = "su 命令可执行"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val out = Sh.su("id")
        val hit = out != null && (out.contains("uid=0") || out.contains("root"))
        return if (hit) Finding.warn(id, title, category, "su works: ${out?.take(40)}")
        else Finding.pass(id, title, category, "su not executable")
    }
}

class SystemRwCheck : Check {
    override val id = "adv.system_rw"
    override val title = "系统分区可写"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val mounts = Fs.read("/proc/mounts")
        val hits = listOf("/system", "/vendor", "/product", "/system_ext").filter { part ->
            mounts.lineSequence().any { line -> line.contains(" $part ") && line.contains("rw") }
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "system partitions read-only")
        else Finding.warn(id, title, category, "rw: ${hits.joinToString()}")
    }
}

class DmVerityCheck : Check {
    override val id = "adv.dm_verity"
    override val title = "dm-verity 状态"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val mode = Props.get("ro.boot.veritymode")
        val verified = Props.get("partition.system.verified")
        val hit = mode.equals("disabled", true) || verified == "0"
        val ev = "veritymode=$mode; system.verified=$verified"
        return if (hit) Finding.warn(id, title, category, ev)
        else Finding.pass(id, title, category, ev)
    }
}

class DangerousPropsCheck : Check {
    override val id = "adv.dangerous_props"
    override val title = "危险系统属性"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val checks = mapOf(
            "ro.adb.secure" to "0",
            "service.adb.root" to "1",
            "ro.allow.mock.location" to "1",
            "ro.debuggable" to "1",
            "ro.secure" to "0",
            "ro.build.type" to "userdebug",
        )
        val hits = checks.filter { (k, v) -> Props.get(k).equals(v, true) }.keys
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no dangerous props")
        else Finding.warn(id, title, category, "props: ${hits.joinToString()}")
    }
}

class DeveloperOptionsCheck : Check {
    override val id = "adv.dev_options"
    override val title = "开发者选项"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val dev = runCatching {
            android.provider.Settings.Global.getInt(context.contentResolver, "development_settings_enabled", 0)
        }.getOrDefault(0)
        return if (dev == 1) Finding.warn(id, title, category, "development_settings_enabled=1")
        else Finding.pass(id, title, category, "development_settings_enabled=0")
    }
}

class UsbDebuggingCheck : Check {
    override val id = "adv.usb_debug"
    override val title = "USB 调试"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val adb = runCatching {
            android.provider.Settings.Global.getInt(context.contentResolver, "adb_enabled", 0)
        }.getOrDefault(0)
        return if (adb == 1) Finding.warn(id, title, category, "adb_enabled=1")
        else Finding.pass(id, title, category, "adb_enabled=0")
    }
}

class FridaProcessCheck : Check {
    override val id = "adv.frida_proc"
    override val title = "Frida 进程"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val hits = Proc.cmdlines().filter { (_, cmd) -> cmd.lowercase().contains("frida") }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no frida process")
        else Finding.warn(id, title, category, "procs: ${hits.take(5).joinToString { it.second }}")
    }
}

class FridaPortCheck : Check {
    override val id = "adv.frida_port"
    override val title = "Frida 端口"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val open = (27042..27044).filter { Proc.tcpPortOpen(it) }
        return if (open.isEmpty()) Finding.pass(id, title, category, "no frida port")
        else Finding.warn(id, title, category, "ports: ${open.joinToString()}")
    }
}

class FridaFilesCheck : PathCheck(
    "adv.frida_files", "Frida 文件", "Hook",
    listOf(
        "/data/local/tmp/frida-server", "/data/local/tmp/frida", "/data/local/tmp/re.frida.server",
        "/sdcard/frida-server", "/system/bin/frida-server", "/system/xbin/frida-server",
        "/data/local/frida-server",
    ),
)

class RiruCheck : PathCheck(
    "adv.riru", "Riru 框架", "Hook",
    listOf(
        "/data/adb/riru", "/data/adb/riru/lib", "/data/adb/modules/riru-core",
        "/system/lib/libmemtrack_real.so", "/system/lib64/libmemtrack_real.so", "/data/misc/riru",
    ),
)

class TwrpRecoveryCheck : Check {
    override val id = "adv.twrp"
    override val title = "TWRP 恢复"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val paths = listOf(
            "/cache/recovery/last_install", "/cache/recovery/log", "/cache/recovery/command",
            "/tmp/recovery.log", "/sdcard/TWRP", "/external_sd/TWRP",
        )
        val hits = paths.filter { Fs.exists(it) }
        val pkgs = Pkgs.installed(context, listOf("me.twrp.twrpapp", "com.teamwin.twrpapp"))
        val all = hits + pkgs
        return if (all.isEmpty()) Finding.pass(id, title, category, "no twrp")
        else Finding.warn(id, title, category, all.joinToString())
    }
}

class EmulatorDetectionCheck : Check {
    override val id = "adv.emulator"
    override val title = "模拟器检测"
    override val category = "环境"
    override fun run(context: Context): Finding {
        val paths = listOf("/generic_", "/dev/qemu_pipe", "/dev/goldfish_pipe", "/dev/vbox_pipe", "/dev/hvc0")
        val hits = paths.filter { Fs.exists(it) }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no emulator")
        else Finding.warn(id, title, category, hits.joinToString())
    }
}

class InjectedLibrariesCheck : ContentCheck(
    "adv.injected_libs", "注入库", "Hook",
    { Proc.maps() },
    listOf("/data/adb", "/system/", "/vendor/", "/apex/", "/product/", "/system_ext/", "/odm/", "/oem/"),
)

class ZygiskSocketCheck : ContentCheck(
    "adv.zygisk_socket", "Zygisk 套接字", "Hook",
    { Proc.unixSockets() },
    listOf("zygisk", "lspd", "riru", "magisk"),
)

class MagiskModuleCountCheck : Check {
    override val id = "adv.magisk_modules"
    override val title = "Magisk 模块数量"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val dir = "/data/adb/modules"
        val n = Fs.list(dir).size
        return if (n > 0) Finding.warn(id, title, category, "modules=$n")
        else Finding.pass(id, title, category, "modules=0")
    }
}

class DebuggerAttachedCheck : Check {
    override val id = "adv.debugger"
    override val title = "调试器附加"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val tracer = Proc.tracerPid()
        return if (tracer > 0) Finding.warn(id, title, category, "TracerPid=$tracer")
        else Finding.pass(id, title, category, "TracerPid=0")
    }
}

class RootCloakingAppsCheck : PackageCheck(
    "adv.root_cloaking", "Root 隐藏应用", "Root",
    listOf(
        "com.devadvance.rootcloak", "com.devadvance.rootcloakplus",
        "de.robv.android.xposed.installer", "eu.chainfire.xposed.nofing",
        "com.github.uberspot.antisnitch", "io.github.vvb2060.magisk",
        "com.offsec.nhsystem", "com.zachspong.temprootremovejb",
        "com.amphoras.hidemyroot", "com.formyhm.hideroot",
    ),
)

class KernelModulesCheck : Check {
    override val id = "adv.kernel_modules"
    override val title = "内核模块"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val mods = Fs.read("/proc/modules")
        val lines = mods.lines().filter { it.isNotBlank() }
        return if (lines.isNotEmpty()) Finding.warn(id, title, category, "modules=${lines.size}: ${lines.take(3).joinToString { it.substringBefore(' ') }}")
        else Finding.pass(id, title, category, "no kernel modules")
    }
}

class RootManagerIntentCheck : Check {
    override val id = "adv.root_intent"
    override val title = "Root 管理器意图"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val names = listOf(
            "com.topjohnwu.magisk", "io.github.huskydg.magisk", "io.github.vvb2060.magisk",
            "me.weishu.kernelsu", "com.rifsxd.ksunext", "me.bmax.apatch",
            "eu.chainfire.supersu", "com.noshufou.android.su",
        )
        val pm = context.packageManager
        val hits = names.filter { n ->
            runCatching { pm.getLaunchIntentForPackage(n) != null }.getOrDefault(false)
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no root manager intent")
        else Finding.warn(id, title, category, "launchable: ${hits.joinToString()}")
    }
}

// ---------- RevenyInspiredDetector ----------

class CustomRomCheck : Check {
    override val id = "reveny.custom_rom"
    override val title = "第三方 ROM"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val keys = listOf("ro.lineage.version", "ro.lineageos.version", "ro.cm.version", "ro.cyanogenmod.version", "ro.pixel.version")
        val hits = keys.filter { Props.get(it).isNotEmpty() }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "stock rom")
        else Finding.warn(id, title, category, "props: ${hits.joinToString()}")
    }
}

class CustomKernelCheck : Check {
    override val id = "reveny.custom_kernel"
    override val title = "自定义内核"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val ver = Fs.read("/proc/version").lowercase()
        val hits = listOf("lineage", "cyanogen", "custom", "dirty", "ksu", "apatch").filter { ver.contains(it) }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "stock kernel")
        else Finding.warn(id, title, category, "hits: ${hits.joinToString()}")
    }
}

class ResetpropCheck : PathCheck(
    "reveny.resetprop", "resetprop 工具", "Root",
    listOf(
        "/data/adb/magisk/resetprop", "/data/adb/modules/.core/resetprop",
        "/sbin/resetprop", "/system/bin/resetprop", "/system/xbin/resetprop",
    ),
)

class DebugFingerprintCheck : Check {
    override val id = "reveny.debug_fingerprint"
    override val title = "调试指纹"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val fp = android.os.Build.FINGERPRINT.lowercase()
        val hits = listOf("test-keys", "userdebug", "eng").filter { fp.contains(it) }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "fingerprint=$fp")
        else Finding.warn(id, title, category, "hits: ${hits.joinToString()}")
    }
}

class HmaSocketCheck : ContentCheck(
    "reveny.hma_socket", "HMA 套接字", "Hook",
    { Proc.unixSockets() },
    listOf("hidemyapplist", "hma", "com.tsng"),
)

class MountInconsistencyCheck : Check {
    override val id = "reveny.mount"
    override val title = "挂载不一致"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val mounts = Fs.read("/proc/mounts")
        val info = Fs.read("/proc/self/mountinfo")
        val a = mounts.lines().map { it.substringAfter(" ").substringBefore(" ") }.toSet()
        val b = info.lines().map { it.substringAfter(" - ").substringBefore(" ") }.toSet()
        val diff = a.filter { it.isNotEmpty() && !b.contains(it) }
        return if (diff.isEmpty()) Finding.pass(id, title, category, "consistent")
        else Finding.warn(id, title, category, "diff: ${diff.take(5).joinToString()}")
    }
}

class AddonDCheck : PathCheck(
    "reveny.addon_d", "addon.d / install-recovery", "Root",
    listOf("/system/addon.d", "/system/etc/install-recovery.sh", "/system/bin/install-recovery.sh"),
)

class VendorSepolicyCheck : PathCheck(
    "reveny.vendor_sepolicy", "Vendor Sepolicy", "系统",
    listOf("/vendor/etc/selinux/vendor_sepolicy.cil"),
)

class FrameworkPatchCheck : Check {
    override val id = "reveny.framework"
    override val title = "Framework 修改"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val hits = listOf(
            "/system/framework/services.jar.bak", "/system/framework/services.odex.bak",
            "/system/framework/services.vdex.bak", "/system/framework/boot.oat.bak",
        ).filter { Fs.exists(it) }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no framework patch")
        else Finding.warn(id, title, category, hits.joinToString())
    }
}

class HmaDataScanCheck : PackageCheck(
    "reveny.hma_data", "HMA 数据应用", "Hook",
    listOf("com.tsng.hidemyapplist", "com.tsng.hidemyapplist.debug", "cn.hidemyapplist"),
)

class HmaTimingCheck : Check {
    override val id = "reveny.hma_timing"
    override val title = "HMA 时序检测"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        // 检测包名查询是否被拦截导致延迟异常
        val t0 = System.nanoTime()
        runCatching { context.packageManager.getInstalledPackages(0) }
        val ms = (System.nanoTime() - t0) / 1_000_000
        return if (ms > 500) Finding.warn(id, title, category, "pm query=${ms}ms")
        else Finding.pass(id, title, category, "pm query=${ms}ms")
    }
}

class DataAppScanCheck : Check {
    override val id = "reveny.data_app"
    override val title = "Data/app 扫描"
    override val category = "环境"
    override fun run(context: Context): Finding {
        val apps = Fs.list("/data/app")
        return if (apps.isEmpty()) Finding.pass(id, title, category, "no access to /data/app")
        else Finding.pass(id, title, category, "entries=${apps.size}")
    }
}

// ---------- RuruInspiredDetector ----------

class DualProfileCheck : Check {
    override val id = "ruru.dual_profile"
    override val title = "多用户 / 工作资料"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val um = context.getSystemService(Context.USER_SERVICE) as? android.os.UserManager
        val n = um?.userProfiles?.size ?: 1
        return if (n > 1) Finding.warn(id, title, category, "profiles=$n")
        else Finding.pass(id, title, category, "profiles=$n")
    }
}

class XPrivacyLuaCheck : PathCheck(
    "ruru.xprivacy", "XPrivacyLua 文件", "Hook",
    listOf("/data/system/xlua", "/data/system/xedge", "/data/misc/clipboard"),
)

class PrivacySpaceCheck : PathCheck(
    "ruru.privacy_space", "隐私空间", "Hook",
    listOf("/data/system/cn.geektang.privacyspace", "/data/misc/hide_my_applist"),
)

class PmCommandDiscrepancyCheck : Check {
    override val id = "ruru.pm_discrepancy"
    override val title = "包管理差异"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val viaApi = context.packageManager.getInstalledPackages(0).map { it.packageName }.toSet()
        val viaSh = Sh.run("pm", "list", "packages")?.lines()
            ?.map { it.removePrefix("package:").trim() }?.filter { it.isNotEmpty() }?.toSet() ?: emptySet()
        val diff = viaApi.filter { viaSh.isNotEmpty() && !viaSh.contains(it) }
        return if (diff.isEmpty()) Finding.pass(id, title, category, "consistent (api=${viaApi.size}, pm=${viaSh.size})")
        else Finding.warn(id, title, category, "only in api: ${diff.take(5).joinToString()}")
    }
}

class AccountListCheck : Check {
    override val id = "ruru.accounts"
    override val title = "账户列表异常"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val am = context.getSystemService(Context.ACCOUNT_SERVICE) as? android.accounts.AccountManager
        val n = am?.getAccounts()?.size ?: 0
        return Finding.pass(id, title, category, "accounts=$n")
    }
}

class VpnConnectionCheck : Check {
    override val id = "ruru.vpn"
    override val title = "VPN 连接"
    override val category = "监听"
    override fun run(context: Context): Finding {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
        val nets = cm?.allNetworks ?: return Finding.pass(id, title, category, "no vpn")
        val vpn = nets.any { n ->
            cm.getNetworkCapabilities(n)?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true
        }
        return if (vpn) Finding.warn(id, title, category, "vpn active")
        else Finding.pass(id, title, category, "no vpn")
    }
}

// ---------- RikkaXInspiredDetector ----------

class MiuiRootAccessCheck : Check {
    override val id = "rikka.miui_root"
    override val title = "MIUI Root 访问"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val v = Props.get("persist.sys.root_access")
        return if (v.isNotEmpty() && v != "0") Finding.warn(id, title, category, "root_access=$v")
        else Finding.pass(id, title, category, "root_access=${v.ifEmpty { "0" }}")
    }
}

class LineageRomCheck : Check {
    override val id = "rikka.lineage"
    override val title = "LineageOS ROM"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val keys = listOf("ro.lineage.version", "ro.cm.version", "ro.lineage.device")
        val hits = keys.filter { Props.get(it).isNotEmpty() }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no lineage")
        else Finding.warn(id, title, category, "props: ${hits.joinToString()}")
    }
}

class OemUnlockSupportedCheck : Check {
    override val id = "rikka.oem_unlock"
    override val title = "OEM 解锁支持"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val supported = Props.get("ro.oem_unlock_supported")
        val allowed = Props.get("sys.oem_unlock_allowed")
        val hit = allowed == "1"
        val ev = "supported=$supported; allowed=$allowed"
        return if (hit) Finding.warn(id, title, category, ev)
        else Finding.pass(id, title, category, ev)
    }
}

class KnoxWarrantyCheck : Check {
    override val id = "rikka.knox"
    override val title = "Samsung Knox 保修"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val bit = Props.get("ro.boot.warranty_bit")
        val active = Props.get("ro.boot.knox_active")
        val hit = bit == "1" || active == "1"
        val ev = "warranty_bit=$bit; knox_active=$active"
        return if (hit) Finding.warn(id, title, category, ev)
        else Finding.pass(id, title, category, ev)
    }
}

class HuaweiEmuiCheck : Check {
    override val id = "rikka.huawei"
    override val title = "华为 EMUI 属性"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val keys = listOf("ro.build.version.emui", "ro.build.version.hmos", "ro.product.build.type")
        val hits = keys.filter { Props.get(it).isNotEmpty() }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "not huawei")
        else Finding.pass(id, title, category, "props: ${hits.joinToString()}")
    }
}

class FlymeCheck : Check {
    override val id = "rikka.flyme"
    override val title = "Flyme 设备"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val v = Props.get("ro.flyme.version")
        return if (v.isNotEmpty()) Finding.pass(id, title, category, "flyme=$v")
        else Finding.pass(id, title, category, "not flyme")
    }
}

class ColorOsCheck : Check {
    override val id = "rikka.coloros"
    override val title = "ColorOS / OnePlus ROM"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val keys = listOf("ro.build.version.opporom", "ro.build.version.oplusrom", "ro.oxygen.version")
        val hits = keys.filter { Props.get(it).isNotEmpty() }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "not coloros")
        else Finding.pass(id, title, category, "props: ${hits.joinToString()}")
    }
}

class MiuiRegionCheck : Check {
    override val id = "rikka.miui_region"
    override val title = "MIUI / HyperOS 区域"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val keys = listOf("ro.miui.region", "ro.mi.os.version.name", "ro.mi.os.version.incremental")
        val hits = keys.filter { Props.get(it).isNotEmpty() }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "not miui")
        else Finding.pass(id, title, category, "props: ${hits.joinToString()}")
    }
}

class SeccompStatusCheck : Check {
    override val id = "rikka.seccomp"
    override val title = "Seccomp 状态"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val status = Proc.status()
        val seccomp = status.lineSequence().firstOrNull { it.startsWith("Seccomp:") }?.trim() ?: ""
        return Finding.pass(id, title, category, seccomp.ifEmpty { "unknown" })
    }
}

class CoreCrackCheck : Check {
    override val id = "rikka.core_crack"
    override val title = "Core 破解 / 幸运破解器"
    override val category = "环境"
    override fun run(context: Context): Finding {
        val pkgs = Pkgs.installed(context, listOf(
            "cc.luckypatcher", "com.luckypatcher", "cc.meditato.luckypatcher",
            "com.forpda.lp", "cc.happylife.luckypatcher", "com.chelpus.lackypatch",
            "com.dimonvideo.luckypatcher", "ru.luckypatcher",
        ))
        val files = listOf(
            "/system/framework/services.jar.bak", "/system/framework/services.odex.bak",
            "/system/framework/services.vdex.bak", "/data/system/lp_install.log",
        ).filter { Fs.exists(it) }
        val all = pkgs + files
        return if (all.isEmpty()) Finding.pass(id, title, category, "no luckypatcher")
        else Finding.warn(id, title, category, all.joinToString())
    }
}

// ---------- SystemIntegrityDetector ----------

class AvbBootStateCheck : Check {
    override val id = "sysint.avb"
    override val title = "AVB 启动状态"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val vbs = Props.get("ro.boot.verifiedbootstate")
        val verity = Props.get("ro.boot.veritymode")
        val locked = Props.get("ro.boot.flash.locked")
        val bad = vbs.equals("orange", true) || verity.equals("disabled", true) || locked == "0"
        val ev = "verifiedbootstate=$vbs; veritymode=$verity; flash.locked=$locked"
        return if (bad) Finding.warn(id, title, category, ev)
        else Finding.pass(id, title, category, ev)
    }
}

class TeeHardwareBackedCheck : Check {
    override val id = "sysint.tee"
    override val title = "TEE 硬件支持"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val out = Sh.run("dumpsys", "tee", "list") ?: ""
        return if (out.isBlank()) Finding.unknown(id, title, category, "tee info unavailable")
        else Finding.pass(id, title, category, "tee info length=${out.length}")
    }
}

class KeystoreAttestationCheck : Check {
    override val id = "sysint.attestation"
    override val title = "Keystore 证明"
    override val category = "系统"
    override fun run(context: Context): Finding {
        return try {
            val ks = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val aliases = ks.aliases().toList()
            Finding.pass(id, title, category, "keystore aliases=${aliases.size}")
        } catch (_: Throwable) {
            Finding.unknown(id, title, category, "keystore unavailable")
        }
    }
}

class SuspiciousRootDaemonsCheck : Check {
    override val id = "sysint.daemons"
    override val title = "可疑 Root 守护进程"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val hits = Proc.cmdlines().filter { (_, cmd) ->
            val c = cmd.lowercase()
            c.contains("daemon") && (c.contains("su") || c.contains("root") || c.contains("magisk"))
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no suspicious daemon")
        else Finding.warn(id, title, category, "procs: ${hits.take(5).joinToString { it.second }}")
    }
}

class PropTamperingCheck : PathCheck(
    "sysint.prop_tamper", "属性篡改工具", "Root",
    listOf(
        "/data/adb/magisk/resetprop", "/data/adb/magisk/bin/resetprop",
        "/sbin/resetprop", "/sbin/.magisk/bin/resetprop",
    ),
)

class SuExtendedCheck : PathCheck(
    "sysint.su_ext", "su 扩展路径", "Root",
    listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/vendor/bin/su",
        "/system/usr/we-need-root/su", "/system/app/Superuser.apk",
        "/sbin/.magisk/bin/su", "/dev/.magisk/su", "/data/adb/su",
        "/data/adb/magisk/busybox",
    ),
)

class SnapdragonPatchCheck : Check {
    override val id = "sysint.snapdragon"
    override val title = "高通安全补丁"
    override val category = "系统"
    override fun run(context: Context): Finding {
        val soc = Props.get("ro.soc.model")
        val patch = Props.get("ro.build.version.security_patch")
        return Finding.pass(id, title, category, "soc=$soc; patch=$patch")
    }
}

// ---------- HunterDetector ----------

class HunterPackagesCheck : PackageCheck(
    "hunter.packages", "Hunter / LSPlant 包", "Hook",
    listOf(
        "io.github.lsposed.manager", "io.github.lsposed.lsplant", "io.github.sdklodge.hunter",
        "io.github.sdklodge.rposedbridge", "com.lsposed.manager", "org.lsposed.manager",
    ),
)

class HunterPropsCheck : Check {
    override val id = "hunter.props"
    override val title = "LSPlant / Hunter 属性"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val keys = listOf("ro.lsplant.version", "persist.lsplant.loaded", "init.svc.hunter",
            "persist.hunter.api", "ro.hunter.version")
        val hits = keys.filter { Props.get(it).isNotEmpty() }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no hunter props")
        else Finding.warn(id, title, category, "props: ${hits.joinToString()}")
    }
}

class RposedClassCheck : Check {
    override val id = "hunter.rposed"
    override val title = "RposedBridge 类"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val hits = ArrayList<String>()
        runCatching { Class.forName("io.github.sdklodge.rposedbridge.RposedBridge"); hits.add("RposedBridge") }
        runCatching { Class.forName("io.github.lsplant.LSPlant"); hits.add("LSPlant") }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no rposed class")
        else Finding.warn(id, title, category, hits.joinToString())
    }
}

class ElfSymbolsCheck : Check {
    override val id = "hunter.elf"
    override val title = "ELF 符号检测"
    override val category = "Hook"
    override fun run(context: Context): Finding {
        val maps = Proc.maps()
        val hits = listOf("lsplant", "rposed", "lsposed").filter { maps.lowercase().contains(it) }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no elf symbols")
        else Finding.warn(id, title, category, hits.joinToString())
    }
}

// ---------- RootBeerFreshDetector ----------

class DangerousAppsCheck : PackageCheck(
    "rootbeer.dangerous", "危险应用", "环境",
    listOf(
        "com.chelpus.luckypatcher", "com.ramdroid.appquarantinepro", "com.blackmartalpha",
        "org.blackmart.market", "com.allinone.free", "com.repodroid.app",
        "org.creeplays.hack", "com.baseappfull.fwd", "com.zmapp", "com.dv.marketmod.installer",
    ),
)

class RootCloakingCheck : PackageCheck(
    "rootbeer.cloaking", "Root 隐藏应用", "Root",
    listOf("com.saurik.substrate", "com.amphoras.hidemyrootadfree"),
)

class PathBasedSuCheck : Check {
    override val id = "rootbeer.path_su"
    override val title = "路径型 su 二进制"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val dirs = listOf(
            "/data/local/", "/data/local/bin/", "/data/local/xbin/", "/sbin/", "/su/bin/",
            "/system/bin/", "/system/bin/.ext/", "/system/bin/failsafe/",
            "/system/sd/xbin/", "/system/usr/we-need-root/",
        )
        val hits = dirs.filter { Fs.exists("${it}su") }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "no su")
        else Finding.warn(id, title, category, "dirs: ${hits.joinToString()}")
    }
}

class MountRwPathsCheck : Check {
    override val id = "rootbeer.mount_rw"
    override val title = "挂载为可写的路径"
    override val category = "Root"
    override fun run(context: Context): Finding {
        val mounts = Fs.read("/proc/mounts")
        val paths = listOf("/system", "/system/bin", "/system/sbin", "/system/xbin", "/vendor/bin", "/sbin", "/etc")
        val hits = paths.filter { p ->
            mounts.lineSequence().any { line -> line.contains(" $p ") && line.contains("rw") }
        }
        return if (hits.isEmpty()) Finding.pass(id, title, category, "all read-only")
        else Finding.warn(id, title, category, "rw: ${hits.joinToString()}")
    }
}
