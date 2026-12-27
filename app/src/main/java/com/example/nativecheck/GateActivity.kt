package com.example.nativecheck

import android.content.Intent
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.example.nativecheck.device.BioAuth
import com.example.nativecheck.device.DeviceId
import com.example.nativecheck.device.GateClient
import com.example.nativecheck.device.GateResult
import com.example.nativecheck.device.GateStatus

/**
 * 验证端（黑金样式）：
 * 1. 展示 32 位设备 ID 与机型
 * 2. 指纹确认后提交申请
 * 3. 后台同意后，指纹确认进入检测主页
 */
class GateActivity : AppCompatActivity() {

    private lateinit var status: TextView
    private lateinit var detail: TextView
    private lateinit var action: TextView
    private lateinit var deviceId: String
    private var busy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        deviceId = DeviceId.get(this)
        buildUi()
        refresh()
    }

    override fun onResume() {
        super.onResume()
        if (!busy) refresh()
    }

    private fun buildUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(28), dp(20), dp(28))
            gravity = Gravity.CENTER_HORIZONTAL
        }
        val brand = TextView(this).apply {
            text = "NATIVE CHECK"
            textSize = 13f; letterSpacing = 0.22f
            setTypeface(null, android.graphics.Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@GateActivity, R.color.primary))
        }
        root.addView(brand)

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = ContextCompat.getDrawable(this@GateActivity, R.drawable.bg_hero)
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }
        status = TextView(this).apply {
            text = "正在核验设备"
            textSize = 22f
            setTypeface(null, android.graphics.Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@GateActivity, R.color.primary))
            gravity = Gravity.CENTER
        }
        detail = TextView(this).apply {
            textSize = 13f
            setTextColor(ContextCompat.getColor(this@GateActivity, R.color.text_secondary))
            gravity = Gravity.CENTER
            setPadding(0, dp(10), 0, 0)
        }
        card.addView(status)
        card.addView(detail)
        root.addView(card,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { topMargin = dp(20); bottomMargin = dp(18) }
        )

        val idLabel = TextView(this).apply {
            text = "设备 ID（32 位）"
            textSize = 11f
            setTextColor(ContextCompat.getColor(this@GateActivity, R.color.text_faint))
        }
        val idValue = TextView(this).apply {
            text = deviceId
            textSize = 14f
            setTypeface(android.graphics.Typeface.MONOSPACE, android.graphics.Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@GateActivity, R.color.accent))
            gravity = Gravity.CENTER
            setPadding(0, dp(4), 0, dp(2))
        }
        val modelValue = TextView(this).apply {
            text = DeviceId.model()
            textSize = 13f
            setTextColor(ContextCompat.getColor(this@GateActivity, R.color.text_secondary))
            gravity = Gravity.CENTER
        }
        root.addView(idLabel)
        root.addView(idValue)
        root.addView(modelValue)

        action = TextView(this).apply {
            text = "刷新状态"
            textSize = 16f
            gravity = Gravity.CENTER
            setTypeface(null, android.graphics.Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@GateActivity, R.color.on_gold))
            background = ContextCompat.getDrawable(this@GateActivity, R.drawable.bg_button)
            setPadding(0, dp(14), 0, dp(14))
            isClickable = true
            isFocusable = true
            setOnClickListener { refresh() }
        }
        root.addView(action,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { topMargin = dp(24) }
        )

        val tip = TextView(this).apply {
            text = "首次使用需通过系统指纹确认后提交申请，后台同意后方可进入检测。"
            textSize = 12f
            gravity = Gravity.CENTER
            setTextColor(ContextCompat.getColor(this@GateActivity, R.color.text_faint))
            setPadding(0, dp(16), 0, 0)
        }
        root.addView(tip)

        setContentView(androidx.core.widget.NestedScrollView(this).apply {
            isFillViewport = true
            addView(root)
        })
    }

    private fun refresh() {
        busy = true
        setLoading()
        Thread {
            val r = GateClient.hello(deviceId)
            runOnUiThread { applyResult(r) }
        }.start()
    }

    private fun setLoading() {
        busy = true
        action.isEnabled = false
        action.alpha = 0.6f
        action.text = "核验中…"
        status.text = "正在核验设备"
        status.setTextColor(ContextCompat.getColor(this, R.color.primary))
        detail.text = "设备 ID：$deviceId"
    }

    private fun applyResult(r: GateResult) {
        busy = false
        action.isEnabled = true
        action.alpha = 1f
        val model = DeviceId.model()
        when (r.status) {
            GateStatus.APPROVED -> {
                status.text = "验证已通过"
                status.setTextColor(ContextCompat.getColor(this, R.color.status_pass))
                detail.text = "机型：$model\n指纹确认后进入检测"
                action.text = "指纹进入检测"
                action.setOnClickListener { enterWithBio() }
            }
            GateStatus.PENDING -> {
                status.text = "等待后台同意"
                status.setTextColor(ContextCompat.getColor(this, R.color.status_warn))
                detail.text = "申请已提交，请联系管理员在后台同意。\n机型：$model"
                action.text = "刷新状态"
                action.setOnClickListener { refresh() }
            }
            GateStatus.NONE -> {
                status.text = "未验证设备"
                status.setTextColor(ContextCompat.getColor(this, R.color.status_warn))
                detail.text = "机型：$model\n需要指纹确认后提交申请"
                action.text = "指纹提交申请"
                action.setOnClickListener { applyWithBio() }
            }
            GateStatus.REJECTED -> {
                status.text = "申请被拒绝"
                status.setTextColor(ContextCompat.getColor(this, R.color.status_fail))
                detail.text = "该设备未获授权进入检测。"
                action.text = "刷新状态"
                action.setOnClickListener { refresh() }
            }
            GateStatus.BANNED -> {
                status.text = "设备已被拉黑"
                status.setTextColor(ContextCompat.getColor(this, R.color.status_fail))
                detail.text = "禁止进入检测软件。"
                action.isEnabled = false
                action.alpha = 0.5f
                action.text = "已禁止"
            }
            GateStatus.OFFLINE -> {
                status.text = "无法连接验证服务"
                status.setTextColor(ContextCompat.getColor(this, R.color.status_fail))
                detail.text = "请检查网络后重试。\n机型：$model"
                action.text = "重试"
                action.setOnClickListener { refresh() }
            }
        }
    }

    private fun applyWithBio() {
        if (!BioAuth.available(this)) {
            detail.text = "此设备未设置强生物识别（指纹/面容），无法提交申请。"
            return
        }
        BioAuth.confirm(this, "确认提交验证申请", DeviceId.model(),
            onSuccess = {
                Thread {
                    GateClient.request(deviceId, DeviceId.model(), DeviceId.info().toString())
                    val r = GateClient.hello(deviceId)
                    runOnUiThread { applyResult(r) }
                }.start()
            },
            onFail = { msg -> detail.text = msg })
    }

    private fun enterWithBio() {
        if (!BioAuth.available(this)) {
            detail.text = "此设备未设置强生物识别（指纹/面容），无法进入。"
            return
        }
        BioAuth.confirm(this, "验证身份进入检测", DeviceId.model(),
            onSuccess = {
                startActivity(Intent(this, MainActivity::class.java))
                finish()
            },
            onFail = { msg -> detail.text = msg })
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), resources.displayMetrics).toInt()
}
