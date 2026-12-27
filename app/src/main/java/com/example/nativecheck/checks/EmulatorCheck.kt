package com.example.nativecheck.checks

import android.content.Context
import android.os.Build
import com.example.nativecheck.Check
import com.example.nativecheck.Finding
import java.io.File

/**
 * 检测模拟器 / 虚拟化环境。
 * 判据：特征设备节点 + Build 硬件指纹，多路命中以提高置信度。
 */
class EmulatorCheck : Check {
    override val id = "emulator.signature"
    override val title = "模拟器环境"
    override val category = "环境"

    private val markerFiles = listOf(
        "/dev/goldfish_pipe",
        "/dev/qemu_pipe",
        "/dev/socket/genyd",
        "/dev/socket/baseband_genyd",
        "/sys/qemu_trace",
        "/system/lib/libc_malloc_debug_qemu.so",
    )

    private val markerStrings = listOf(
        "goldfish", "ranchu", "qemu", "genymotion", "bluestacks", "vbox", "nox", "ldplayer",
    )

    override fun run(context: Context): Finding {
        val fileHits = markerFiles.filter { runCatching { File(it).exists() }.getOrDefault(false) }
        val fingerprint = "${Build.HARDWARE} ${Build.FINGERPRINT} ${Build.MODEL}".lowercase()
        val stringHits = markerStrings.filter { fingerprint.contains(it) }

        val evidence = buildString {
            append("files=[${fileHits.joinToString()}]; ")
            append("fingerprint hits=[${stringHits.joinToString()}]")
        }
        return when {
            fileHits.isNotEmpty() || stringHits.isNotEmpty() ->
                Finding.fail(id, title, category, evidence)
            else -> Finding.pass(id, title, category, evidence)
        }
    }
}
