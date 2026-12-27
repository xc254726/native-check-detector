package com.example.nativecheck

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
        checks.RootManagerCheck(),
        checks.SuBinaryCheck(),
        checks.BootloaderStateCheck(),
        checks.SelinuxCheck(),
        checks.EmulatorCheck(),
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
