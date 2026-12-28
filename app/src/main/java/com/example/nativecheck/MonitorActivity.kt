package com.example.nativecheck

import android.content.Context
import android.graphics.Typeface
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.example.nativecheck.monitor.MonitorEngine

/**
 * 监听检测：
 * 1. 选择一个目标软件
 * 2. 打开监听，切到目标软件
 * 3. 目标软件被打开时自动触发检测，看是否有脚本随之运行
 */
class MonitorActivity : AppCompatActivity() {

    private lateinit var statusText: TextView
    private lateinit var detailText: TextView
    private lateinit var pickButton: TextView
    private lateinit var toggleButton: TextView
    private var watching = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildUi()
        startLoop()
    }

    override fun onResume() {
        super.onResume()
        updateUi()
    }

    private fun buildUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(20), dp(16), dp(28))
            gravity = Gravity.CENTER_HORIZONTAL
        }

        val title = TextView(this).apply {
            text = "监听检测"
            textSize = 20f
            setTypeface(null, Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@MonitorActivity, R.color.primary))
            gravity = Gravity.CENTER
        }
        root.addView(title)

        val tip = TextView(this).apply {
            text = "选择目标软件并开启监听，切到目标软件后会检测是否有脚本随之运行。"
            textSize = 12f
            setTextColor(ContextCompat.getColor(this@MonitorActivity, R.color.text_secondary))
            gravity = Gravity.CENTER
            setPadding(0, dp(10), 0, dp(18))
        }
        root.addView(tip)

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = ContextCompat.getDrawable(this@MonitorActivity, R.drawable.bg_hero)
            setPadding(dp(18), dp(18), dp(18), dp(18))
        }
        statusText = TextView(this).apply {
            text = "未开启监听"
            textSize = 18f
            setTypeface(null, Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@MonitorActivity, R.color.primary))
            gravity = Gravity.CENTER
        }
        detailText = TextView(this).apply {
            text = "目标：未选择"
            textSize = 12f
            setTextColor(ContextCompat.getColor(this@MonitorActivity, R.color.text_secondary))
            gravity = Gravity.CENTER
            setPadding(0, dp(10), 0, 0)
        }
        card.addView(statusText)
        card.addView(detailText)
        root.addView(card,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { bottomMargin = dp(16) }
        )

        pickButton = makeButton("选择目标软件") { pickTarget() }
        root.addView(pickButton,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { bottomMargin = dp(10) }
        )
        toggleButton = makeButton("开启监听") { toggleWatching() }
        root.addView(toggleButton,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        )

        setContentView(androidx.core.widget.NestedScrollView(this).apply {
            isFillViewport = true
            addView(root)
        })
    }

    private fun makeButton(label: String, onClick: () -> Unit): TextView =
        TextView(this).apply {
            text = label
            textSize = 15f
            gravity = Gravity.CENTER
            setTypeface(null, Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@MonitorActivity, R.color.on_gold))
            background = ContextCompat.getDrawable(this@MonitorActivity, R.drawable.bg_button)
            setPadding(0, dp(13), 0, dp(13))
            isClickable = true
            setOnClickListener { onClick() }
        }

    private fun pickTarget() {
        // 简单列表：所有已安装应用
        val pm = packageManager
        val apps = runCatching {
            pm.getInstalledApplications(0).map { it.packageName to pm.getApplicationLabel(it).toString() }
                .sortedBy { it.second }
        }.getOrDefault(emptyList())
        val names = apps.map { "${it.second} (${it.first})" }.toTypedArray()
        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("选择目标软件")
            .setItems(names) { _, which ->
                MonitorEngine.setTarget(this, apps[which].first)
                updateUi()
            }
            .show()
    }

    private fun toggleWatching() {
        if (!MonitorEngine.hasUsageAccess(this)) {
            detailText.text = "需要「使用情况访问」权限，请到系统设置开启"
            startActivity(android.content.Intent(android.provider.Settings.ACTION_USAGE_ACCESS_SETTINGS))
            return
        }
        watching = !watching
        updateUi()
    }

    private fun startLoop() {
        Thread {
            while (!isFinishing) {
                if (watching) {
                    val target = MonitorEngine.target(this)
                    if (target != null) {
                        val fg = MonitorEngine.foregroundPackage(this)
                        if (fg == target) {
                            val evidence = MonitorEngine.captureEvidence(this)
                            MonitorEngine.markTrigger(this)
                            runOnUiThread {
                                statusText.text = "检测到目标软件已打开"
                                detailText.text = buildString {
                                    append("目标：").append(target).append('\n')
                                    append("触发次数：").append(MonitorEngine.count(this@MonitorActivity)).append('\n')
                                    if (evidence.isEmpty()) {
                                        append("未发现脚本运行痕迹")
                                    } else {
                                        append("发现脚本/进程：\n").append(evidence.take(8).joinToString("\n"))
                                    }
                                }
                            }
                        }
                    }
                }
                Thread.sleep(1500)
            }
        }.start()
    }

    private fun updateUi() {
        val target = MonitorEngine.target(this)
        detailText.text = buildString {
            append("目标：").append(target ?: "未选择").append('\n')
            append("触发次数：").append(MonitorEngine.count(this@MonitorActivity))
        }
        statusText.text = if (watching) "监听中" else "未开启监听"
        statusText.setTextColor(ContextCompat.getColor(
            this,
            if (watching) R.color.status_pass else R.color.primary
        ))
        toggleButton.text = if (watching) "关闭监听" else "开启监听"
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), resources.displayMetrics).toInt()
}
