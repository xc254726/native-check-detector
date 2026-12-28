package com.example.nativecheck

import com.example.nativecheck.checks.SuCommandExecCheck
import com.example.nativecheck.checks.SystemRwCheck
import com.example.nativecheck.checks.DmVerityCheck
import com.example.nativecheck.checks.DangerousPropsCheck
import com.example.nativecheck.checks.DeveloperOptionsCheck
import com.example.nativecheck.checks.UsbDebuggingCheck
import com.example.nativecheck.checks.FridaProcessCheck
import com.example.nativecheck.checks.FridaPortCheck
import com.example.nativecheck.checks.FridaFilesCheck
import com.example.nativecheck.checks.RiruCheck
import com.example.nativecheck.checks.TwrpRecoveryCheck
import com.example.nativecheck.checks.EmulatorDetectionCheck
import com.example.nativecheck.checks.InjectedLibrariesCheck
import com.example.nativecheck.checks.ZygiskSocketCheck
import com.example.nativecheck.checks.MagiskModuleCountCheck
import com.example.nativecheck.checks.DebuggerAttachedCheck
import com.example.nativecheck.checks.RootCloakingAppsCheck
import com.example.nativecheck.checks.KernelModulesCheck
import com.example.nativecheck.checks.RootManagerIntentCheck
import com.example.nativecheck.checks.CustomRomCheck
import com.example.nativecheck.checks.CustomKernelCheck
import com.example.nativecheck.checks.ResetpropCheck
import com.example.nativecheck.checks.DebugFingerprintCheck
import com.example.nativecheck.checks.HmaSocketCheck
import com.example.nativecheck.checks.MountInconsistencyCheck
import com.example.nativecheck.checks.AddonDCheck
import com.example.nativecheck.checks.VendorSepolicyCheck
import com.example.nativecheck.checks.FrameworkPatchCheck
import com.example.nativecheck.checks.HmaDataScanCheck
import com.example.nativecheck.checks.HmaTimingCheck
import com.example.nativecheck.checks.DataAppScanCheck
import com.example.nativecheck.checks.DualProfileCheck
import com.example.nativecheck.checks.XPrivacyLuaCheck
import com.example.nativecheck.checks.PrivacySpaceCheck
import com.example.nativecheck.checks.PmCommandDiscrepancyCheck
import com.example.nativecheck.checks.AccountListCheck
import com.example.nativecheck.checks.VpnConnectionCheck
import com.example.nativecheck.checks.MiuiRootAccessCheck
import com.example.nativecheck.checks.LineageRomCheck
import com.example.nativecheck.checks.OemUnlockSupportedCheck
import com.example.nativecheck.checks.KnoxWarrantyCheck
import com.example.nativecheck.checks.HuaweiEmuiCheck
import com.example.nativecheck.checks.FlymeCheck
import com.example.nativecheck.checks.ColorOsCheck
import com.example.nativecheck.checks.MiuiRegionCheck
import com.example.nativecheck.checks.SeccompStatusCheck
import com.example.nativecheck.checks.CoreCrackCheck
import com.example.nativecheck.checks.AvbBootStateCheck
import com.example.nativecheck.checks.TeeHardwareBackedCheck
import com.example.nativecheck.checks.KeystoreAttestationCheck
import com.example.nativecheck.checks.SuspiciousRootDaemonsCheck
import com.example.nativecheck.checks.PropTamperingCheck
import com.example.nativecheck.checks.SuExtendedCheck
import com.example.nativecheck.checks.SnapdragonPatchCheck
import com.example.nativecheck.checks.HunterPackagesCheck
import com.example.nativecheck.checks.HunterPropsCheck
import com.example.nativecheck.checks.RposedClassCheck
import com.example.nativecheck.checks.ElfSymbolsCheck
import com.example.nativecheck.checks.DangerousAppsCheck
import com.example.nativecheck.checks.RootCloakingCheck
import com.example.nativecheck.checks.PathBasedSuCheck
import com.example.nativecheck.checks.MountRwPathsCheck
import com.example.nativecheck.checks.LsposedApiPropCheck
import com.example.nativecheck.checks.KsuDaemonCheck
import com.example.nativecheck.checks.MagiskDaemonPropCheck
import com.example.nativecheck.checks.SuInPathDirCheck
import com.example.nativecheck.checks.ApatchProcessCheck
import com.example.nativecheck.checks.SuspiciousFileSizeCheck
import com.example.nativecheck.checks.KernelStatAnomalyCheck
import com.example.nativecheck.checks.MagiskProcMountCheck
import com.example.nativecheck.checks.ZygoteInjectionCheck
import com.example.nativecheck.checks.TmpfsMountAnomalyCheck
import com.example.nativecheck.checks.ProcScanCheck
import com.example.nativecheck.checks.RootFilesCheck
import com.example.nativecheck.checks.KernelVersionCheck
import com.example.nativecheck.checks.AttestationFileCheck
import com.example.nativecheck.checks.EvilModulesCheck
import com.example.nativecheck.checks.InstalledRootAppsCheck
import com.example.nativecheck.checks.AccessibilityServicesCheck
import com.example.nativecheck.checks.BootloaderUnlockedCheck
import com.example.nativecheck.checks.VoldIsolationCheck
import com.example.nativecheck.checks.NativeLibraryScanCheck
import com.example.nativecheck.checks.SensitivePackagesCheck
import com.example.nativecheck.checks.MacAddressAnomalyCheck
import com.example.nativecheck.checks.LdPreloadCheck
import com.example.nativecheck.checks.ProcessCapabilitiesCheck
import com.example.nativecheck.checks.MountInfoOverlayCheck
import com.example.nativecheck.checks.TmpfsSbinCheck
import com.example.nativecheck.checks.PrivilegedProcessesCheck
import com.example.nativecheck.checks.TerminalAppsCheck
import com.example.nativecheck.checks.SecurityPatchAgeCheck
import com.example.nativecheck.checks.OemUnlockAllowedCheck
import com.example.nativecheck.checks.MockLocationCheck
import com.example.nativecheck.checks.WirelessAdbCheck
import com.example.nativecheck.checks.ShamikoCheck
import com.example.nativecheck.checks.HiddenBindMountCheck
import com.example.nativecheck.checks.DataLocalTmpAnomalyCheck
import com.example.nativecheck.checks.SuspiciousToolFilesCheck
import com.example.nativecheck.checks.DebugRamdiskCheck
import com.example.nativecheck.checks.MtManagerFilesCheck
import com.example.nativecheck.checks.KernelDirtySuffixCheck
import com.example.nativecheck.checks.Dex2oatAnomalyCheck
import com.example.nativecheck.checks.ScenePortCheck
import com.example.nativecheck.checks.HiddenProcessGroupsCheck
import com.example.nativecheck.checks.NetlinkAnomalyCheck
import com.example.nativecheck.checks.AuditLogProcessCheck
import com.example.nativecheck.checks.MagiskFilesCheck
import com.example.nativecheck.checks.MagiskDirsCheck
import com.example.nativecheck.checks.MagiskPackagesCheck
import com.example.nativecheck.checks.MagiskSuBinaryCheck
import com.example.nativecheck.checks.MagiskUnixSocketCheck
import com.example.nativecheck.checks.MagiskMountCheck
import com.example.nativecheck.checks.MagiskPropsCheck
import com.example.nativecheck.checks.ZygiskLibraryCheck
import com.example.nativecheck.checks.MagiskProcessCheck
import com.example.nativecheck.checks.MagiskDevFilesCheck
import com.example.nativecheck.checks.MagiskSelinuxContextCheck
import com.example.nativecheck.checks.MagiskApexOverlayCheck
import com.example.nativecheck.checks.MagiskTimingCheck
import com.example.nativecheck.checks.ZygiskSmapsCheck
import com.example.nativecheck.checks.KernelSuFilesCheck
import com.example.nativecheck.checks.KernelSuPackagesCheck
import com.example.nativecheck.checks.KernelSuProcessCheck
import com.example.nativecheck.checks.KernelSuPropsCheck
import com.example.nativecheck.checks.KernelSuMountCheck
import com.example.nativecheck.checks.KernelSuLoopDeviceCheck
import com.example.nativecheck.checks.XposedPackagesCheck
import com.example.nativecheck.checks.XposedFilesCheck
import com.example.nativecheck.checks.LsposedFilesCheck
import com.example.nativecheck.checks.XposedPropsCheck
import com.example.nativecheck.checks.XposedMapsCheck
import com.example.nativecheck.checks.XposedStackCheck
import com.example.nativecheck.checks.VirtualFrameworkCheck
import com.example.nativecheck.checks.LsposedSocketCheck
import com.example.nativecheck.checks.LsposedDexCheck
import com.example.nativecheck.checks.LsposedConfigCheck
import com.example.nativecheck.checks.HookedMethodCheck
import com.example.nativecheck.checks.ZygiskEnvCheck
import com.example.nativecheck.checks.LsposedProcessCheck
import com.example.nativecheck.checks.NativeLsposedCheck
import com.example.nativecheck.checks.ApatchCheck
import com.example.nativecheck.checks.SuBinaryCheck
import com.example.nativecheck.checks.RootManagerPackagesCheck
import com.example.nativecheck.checks.TestKeysCheck
import com.example.nativecheck.checks.BusyboxCheck

/** 单个检测项的判定结果。 */
enum class Status { PASS, WARN, FAIL, UNKNOWN }

/**
 * 一条检测结果的统一模型。
 *
 * @property id      稳定标识，如 "root.manager"，用于日志与 issue 追踪
 * @property title   展示名称，如 "Root 管理器"
 * @property status  判定结果
 * @property evidence 命中/未命中的原始观测，展示给用户用于排查误报
 * @property category 分类，用于分组展示
 */
data class Finding(
    val id: String,
    val title: String,
    val status: Status,
    val evidence: String,
    val category: String,
) {
    companion object {
        fun pass(id: String, title: String, category: String, evidence: String = "no hit") =
            Finding(id, title, Status.PASS, evidence, category)

        fun warn(id: String, title: String, category: String, evidence: String) =
            Finding(id, title, Status.WARN, evidence, category)

        fun fail(id: String, title: String, category: String, evidence: String) =
            Finding(id, title, Status.FAIL, evidence, category)

        fun unknown(id: String, title: String, category: String, evidence: String) =
            Finding(id, title, Status.UNKNOWN, evidence, category)
    }
}

/** 每个检测项实现此接口；实现类应无状态、可重复调用。 */
interface Check {
    /** 检测项稳定标识。 */
    val id: String

    /** 展示名称。 */
    val title: String

    /** 分类（Root / 环境 / 系统 …）。 */
    val category: String

    /** 执行检测并返回结果；不允许抛异常，失败时返回 UNKNOWN。 */
    fun run(context: android.content.Context): Finding
}

/** 检测项注册表：新增检测项时在列表里追加即可。 */
object CheckRegistry {
    val checks: List<Check> = listOf(
        MagiskFilesCheck(),
        MagiskDirsCheck(),
        MagiskPackagesCheck(),
        MagiskSuBinaryCheck(),
        MagiskUnixSocketCheck(),
        MagiskMountCheck(),
        MagiskPropsCheck(),
        ZygiskLibraryCheck(),
        MagiskProcessCheck(),
        MagiskDevFilesCheck(),
        MagiskSelinuxContextCheck(),
        MagiskApexOverlayCheck(),
        MagiskTimingCheck(),
        ZygiskSmapsCheck(),
        KernelSuFilesCheck(),
        KernelSuPackagesCheck(),
        KernelSuProcessCheck(),
        KernelSuPropsCheck(),
        KernelSuMountCheck(),
        KernelSuLoopDeviceCheck(),
        XposedPackagesCheck(),
        XposedFilesCheck(),
        LsposedFilesCheck(),
        XposedPropsCheck(),
        XposedMapsCheck(),
        XposedStackCheck(),
        VirtualFrameworkCheck(),
        LsposedSocketCheck(),
        LsposedDexCheck(),
        LsposedConfigCheck(),
        HookedMethodCheck(),
        ZygiskEnvCheck(),
        LsposedProcessCheck(),
        NativeLsposedCheck(),
        ApatchCheck(),
        SuBinaryCheck(),
        RootManagerPackagesCheck(),
        TestKeysCheck(),
        BusyboxCheck(),
        LsposedApiPropCheck(),
        KsuDaemonCheck(),
        MagiskDaemonPropCheck(),
        SuInPathDirCheck(),
        ApatchProcessCheck(),
        SuspiciousFileSizeCheck(),
        KernelStatAnomalyCheck(),
        MagiskProcMountCheck(),
        ZygoteInjectionCheck(),
        TmpfsMountAnomalyCheck(),
        ProcScanCheck(),
        RootFilesCheck(),
        KernelVersionCheck(),
        AttestationFileCheck(),
        EvilModulesCheck(),
        InstalledRootAppsCheck(),
        AccessibilityServicesCheck(),
        BootloaderUnlockedCheck(),
        VoldIsolationCheck(),
        NativeLibraryScanCheck(),
        SensitivePackagesCheck(),
        MacAddressAnomalyCheck(),
        LdPreloadCheck(),
        ProcessCapabilitiesCheck(),
        MountInfoOverlayCheck(),
        TmpfsSbinCheck(),
        PrivilegedProcessesCheck(),
        TerminalAppsCheck(),
        SecurityPatchAgeCheck(),
        OemUnlockAllowedCheck(),
        MockLocationCheck(),
        WirelessAdbCheck(),
        ShamikoCheck(),
        HiddenBindMountCheck(),
        DataLocalTmpAnomalyCheck(),
        SuspiciousToolFilesCheck(),
        DebugRamdiskCheck(),
        MtManagerFilesCheck(),
        KernelDirtySuffixCheck(),
        Dex2oatAnomalyCheck(),
        ScenePortCheck(),
        HiddenProcessGroupsCheck(),
        NetlinkAnomalyCheck(),
        AuditLogProcessCheck(),
        SuCommandExecCheck(),
        SystemRwCheck(),
        DmVerityCheck(),
        DangerousPropsCheck(),
        DeveloperOptionsCheck(),
        UsbDebuggingCheck(),
        FridaProcessCheck(),
        FridaPortCheck(),
        FridaFilesCheck(),
        RiruCheck(),
        TwrpRecoveryCheck(),
        EmulatorDetectionCheck(),
        InjectedLibrariesCheck(),
        ZygiskSocketCheck(),
        MagiskModuleCountCheck(),
        DebuggerAttachedCheck(),
        RootCloakingAppsCheck(),
        KernelModulesCheck(),
        RootManagerIntentCheck(),
        CustomRomCheck(),
        CustomKernelCheck(),
        ResetpropCheck(),
        DebugFingerprintCheck(),
        HmaSocketCheck(),
        MountInconsistencyCheck(),
        AddonDCheck(),
        VendorSepolicyCheck(),
        FrameworkPatchCheck(),
        HmaDataScanCheck(),
        HmaTimingCheck(),
        DataAppScanCheck(),
        DualProfileCheck(),
        XPrivacyLuaCheck(),
        PrivacySpaceCheck(),
        PmCommandDiscrepancyCheck(),
        AccountListCheck(),
        VpnConnectionCheck(),
        MiuiRootAccessCheck(),
        LineageRomCheck(),
        OemUnlockSupportedCheck(),
        KnoxWarrantyCheck(),
        HuaweiEmuiCheck(),
        FlymeCheck(),
        ColorOsCheck(),
        MiuiRegionCheck(),
        SeccompStatusCheck(),
        CoreCrackCheck(),
        AvbBootStateCheck(),
        TeeHardwareBackedCheck(),
        KeystoreAttestationCheck(),
        SuspiciousRootDaemonsCheck(),
        PropTamperingCheck(),
        SuExtendedCheck(),
        SnapdragonPatchCheck(),
        HunterPackagesCheck(),
        HunterPropsCheck(),
        RposedClassCheck(),
        ElfSymbolsCheck(),
        DangerousAppsCheck(),
        RootCloakingCheck(),
        PathBasedSuCheck(),
        MountRwPathsCheck()
    )
}

/** 扫描器：顺序执行所有检测项。 */
class Scanner {
    fun scan(context: android.content.Context): List<Finding> =
        CheckRegistry.checks.map { check ->
            try {
                check.run(context)
            } catch (t: Throwable) {
                Finding.unknown(check.id, check.title, check.category, "error: ${t.message}")
            }
        }
}
