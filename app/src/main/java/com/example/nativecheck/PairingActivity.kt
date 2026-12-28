package com.example.nativecheck

import android.content.Context
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.ViewGroup
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.example.nativecheck.adb.AdbKey
import com.example.nativecheck.adb.AdbMdns
import com.example.nativecheck.adb.AdbPairingClient
import com.example.nativecheck.adb.PreferenceAdbKeyStore

/**
 * 无线调试配对页面：输入配对码，App 通过 mDNS 发现端口并完成配对。
 * 不需要安装 Shizuku App。
 */
class PairingActivity : AppCompatActivity() {

    private lateinit var codeInput: EditText
    private lateinit var portInput: EditText
    private lateinit var status: TextView
    private lateinit var detail: TextView
    private var mdns: AdbMdns? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildUi()
    }

    override fun onDestroy() {
        super.onDestroy()
        mdns?.stop()
    }

    private fun buildUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(20), dp(16), dp(28))
        }
        val title = TextView(this).apply {
            text = "无线调试配对"
            textSize = 20f
            setTypeface(null, android.graphics.Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@PairingActivity, R.color.primary))
            gravity = Gravity.CENTER
        }
        root.addView(title)

        val tip = TextView(this).apply {
            text = "在系统「开发者选项 → 无线调试」里开启，输入配对码。"
            textSize = 12f
            setTextColor(ContextCompat.getColor(this@PairingActivity, R.color.text_secondary))
            gravity = Gravity.CENTER
            setPadding(0, dp(10), 0, dp(16))
        }
        root.addView(tip)

        status = TextView(this).apply {
            text = "等待输入配对码"
            textSize = 16f
            setTextColor(ContextCompat.getColor(this@PairingActivity, R.color.primary))
            gravity = Gravity.CENTER
        }
        root.addView(status)

        detail = TextView(this).apply {
            text = ""
            textSize = 12f
            setTextColor(ContextCompat.getColor(this@PairingActivity, R.color.text_secondary))
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, dp(12))
        }
        root.addView(detail)

        codeInput = EditText(this).apply {
            hint = "6 位配对码"
            setTextColor(ContextCompat.getColor(this@PairingActivity, R.color.text_primary))
            setHintTextColor(ContextCompat.getColor(this@PairingActivity, R.color.text_faint))
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = ContextCompat.getDrawable(this@PairingActivity, R.drawable.bg_card)
        }
        root.addView(codeInput,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { bottomMargin = dp(10) }
        )

        portInput = EditText(this).apply {
            hint = "配对端口（可留空，自动发现）"
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
            setTextColor(ContextCompat.getColor(this@PairingActivity, R.color.text_primary))
            setHintTextColor(ContextCompat.getColor(this@PairingActivity, R.color.text_faint))
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = ContextCompat.getDrawable(this@PairingActivity, R.drawable.bg_card)
        }
        root.addView(portInput,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { bottomMargin = dp(14) }
        )

        val button = TextView(this).apply {
            text = "开始配对"
            textSize = 15f
            gravity = Gravity.CENTER
            setTypeface(null, android.graphics.Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@PairingActivity, R.color.on_gold))
            background = ContextCompat.getDrawable(this@PairingActivity, R.drawable.bg_button)
            setPadding(0, dp(13), 0, dp(13))
            isClickable = true
            setOnClickListener { startPairing() }
        }
        root.addView(button,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        )

        setContentView(androidx.core.widget.NestedScrollView(this).apply {
            isFillViewport = true
            addView(root)
        })
    }

    private fun startPairing() {
        val code = codeInput.text.toString().trim()
        if (code.length < 4) {
            status.text = "请输入配对码"
            return
        }
        val manualPort = portInput.text.toString().trim().toIntOrNull()
        status.text = "正在配对…"
        detail.text = ""

        if (manualPort != null) {
            doPair(code, manualPort)
            return
        }
        mdns?.stop()
        mdns = AdbMdns(this, AdbMdns.TLS_PAIRING) { port ->
            runOnUiThread {
                mdns?.stop()
                doPair(code, port)
            }
        }
        mdns?.start()
        detail.text = "正在自动发现配对端口…"
    }

    private fun doPair(code: String, port: Int) {
        Thread {
            val prefs = getSharedPreferences("nc_adb", Context.MODE_PRIVATE)
            val key = AdbKey(PreferenceAdbKeyStore(prefs), "nativecheck")
            val client = AdbPairingClient("127.0.0.1", port, code, key)
            val ok = try {
                client.start()
            } finally {
                client.close()
            }
            runOnUiThread {
                if (ok) {
                    status.text = "配对成功"
                    detail.text = "已建立无线调试连接"
                } else {
                    status.text = "配对失败"
                    detail.text = "请检查配对码和端口后重试"
                }
            }
        }.start()
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), resources.displayMetrics).toInt()
}
