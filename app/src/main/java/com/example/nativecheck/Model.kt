package com.example.nativecheck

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
        BusyboxCheck()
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
