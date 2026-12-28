package com.example.nativecheck

import android.content.Context
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.example.nativecheck.device.DeviceId
import com.example.nativecheck.device.GateClient
import com.example.nativecheck.monitor.MonitorEngine

/**
 * 黑金主界面（与导航站一致）：
 * 顶部金色标题 / 状态卡 / 渐变检测按钮 / 按分类分组的结果卡片。
 */
class MainActivity : AppCompatActivity() {

    private lateinit var statusText: TextView
    private lateinit var statusCaption: TextView
    private lateinit var scanButton: TextView
    private lateinit var recycler: RecyclerView
    private val scanner = Scanner()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(20), dp(16), dp(28))
        }

        // 顶部品牌区
        val brand = TextView(this).apply {
            text = "NATIVE CHECK"
            textSize = 13f
            letterSpacing = 0.22f
            setTypeface(null, Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@MainActivity, R.color.primary))
            gravity = Gravity.CENTER
        }
        root.addView(brand)

        val divider = View(this).apply {
            background = GradientDrawable().apply {
                setColor(ContextCompat.getColor(this@MainActivity, R.color.line_2))
                cornerRadius = dp(2).toFloat()
            }
        }
        root.addView(divider,
            LinearLayout.LayoutParams(dp(48), dp(2)).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                topMargin = dp(10); bottomMargin = dp(18)
            }
        )

        // 状态卡
        val hero = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = ContextCompat.getDrawable(this@MainActivity, R.drawable.bg_hero)
            setPadding(dp(20), dp(22), dp(20), dp(22))
        }
        statusText = TextView(this).apply {
            text = getString(R.string.home_idle)
            textSize = 24f
            setTypeface(null, Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@MainActivity, R.color.primary))
            gravity = Gravity.CENTER
        }
        statusCaption = TextView(this).apply {
            text = getString(R.string.home_idle_caption)
            textSize = 13f
            setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_secondary))
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, 0)
        }
        hero.addView(statusText)
        hero.addView(statusCaption)
        root.addView(hero,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { bottomMargin = dp(18) }
        )

        // 渐变按钮
        scanButton = TextView(this).apply {
            text = getString(R.string.scan)
            textSize = 16f
            gravity = Gravity.CENTER
            setTypeface(null, Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@MainActivity, R.color.on_gold))
            background = ContextCompat.getDrawable(this@MainActivity, R.drawable.bg_button)
            setPadding(0, dp(14), 0, dp(14))
            isClickable = true
            isFocusable = true
            setOnClickListener { runScan() }
        }
        root.addView(scanButton,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { bottomMargin = dp(10) }
        )

        // 监听检测入口
        val monitorButton = TextView(this).apply {
            text = "监听检测"
            textSize = 15f
            gravity = Gravity.CENTER
            setTypeface(null, Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@MainActivity, R.color.primary))
            background = ContextCompat.getDrawable(this@MainActivity, R.drawable.bg_card)
            setPadding(0, dp(13), 0, dp(13))
            isClickable = true
            setOnClickListener {
                startActivity(android.content.Intent(this@MainActivity, MonitorActivity::class.java))
            }
        }
        root.addView(monitorButton,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { bottomMargin = dp(18) }
        )

        recycler = RecyclerView(this).apply {
            layoutManager = LinearLayoutManager(this@MainActivity)
            adapter = FindingAdapter(emptyList())
            clipToPadding = false
            setPadding(0, 0, 0, dp(16))
        }
        root.addView(recycler,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        )

        setContentView(androidx.core.widget.NestedScrollView(this).apply {
            isFillViewport = true
            addView(root)
        })
    }

    private fun runScan() {
        scanButton.isEnabled = false
        scanButton.alpha = 0.6f
        scanButton.text = getString(R.string.scanning)
        statusText.text = getString(R.string.home_scanning)
        statusText.setTextColor(ContextCompat.getColor(this, R.color.primary))
        statusCaption.text = getString(R.string.home_scanning_caption)

        Thread {
            RuleStore.refreshIfNeeded(this)
            val local = scanner.scan(this)
            val remote = RuleStore.load(this)?.let { RuleEngine.evaluate(this, it) } ?: emptyList()
            val results = local + remote
            val fails = results.count { it.status == Status.FAIL }
            val warns = results.count { it.status == Status.WARN }
            val verdict = if (fails > 0) "危险" else if (warns > 0) "可疑" else "完美"
            val note = "共 ${results.size} 项 · 危险 $fails · 可疑 $warns"
            // 网络上报必须在后台线程执行，否则会被 Android 阻止
            GateClient.reportHistory(
                DeviceId.get(this), DeviceId.model(), verdict, note,
            )
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                recycler.adapter = FindingAdapter(groupByCategory(results))
                when {
                    fails > 0 -> {
                        statusText.text = getString(R.string.home_bad)
                        statusText.setTextColor(ContextCompat.getColor(this, R.color.status_fail))
                    }
                    warns > 0 -> {
                        statusText.text = getString(R.string.home_warn)
                        statusText.setTextColor(ContextCompat.getColor(this, R.color.status_warn))
                    }
                    else -> {
                        statusText.text = getString(R.string.home_good)
                        statusText.setTextColor(ContextCompat.getColor(this, R.color.status_pass))
                    }
                }
                statusCaption.text = getString(R.string.summary_format, results.size, fails, warns)
                scanButton.isEnabled = true
                scanButton.alpha = 1f
                scanButton.text = getString(R.string.rescan)
            }
        }.start()
    }

    private fun groupByCategory(items: List<Finding>): List<ListItem> {
        val groups = linkedMapOf<String, MutableList<Finding>>()
        items.forEach { groups.getOrPut(it.category) { mutableListOf() }.add(it) }
        val out = mutableListOf<ListItem>()
        groups.forEach { (category, list) ->
            out.add(ListItem.Header(category))
            list.forEach { out.add(ListItem.Row(it)) }
        }
        return out
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), resources.displayMetrics).toInt()

    sealed class ListItem {
        data class Header(val title: String) : ListItem()
        data class Row(val finding: Finding) : ListItem()
    }

    class FindingAdapter(private val items: List<ListItem>) :
        RecyclerView.Adapter<RecyclerView.ViewHolder>() {

        private companion object {
            const val TYPE_HEADER = 0
            const val TYPE_ROW = 1
        }

        override fun getItemViewType(position: Int) = when (items[position]) {
            is ListItem.Header -> TYPE_HEADER
            is ListItem.Row -> TYPE_ROW
        }

        override fun getItemCount() = items.size

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
            val ctx = parent.context
            val lp = RecyclerView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            )
            return if (viewType == TYPE_HEADER) {
                val tv = TextView(ctx).apply {
                    textSize = 12f
                    letterSpacing = 0.12f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(ContextCompat.getColor(ctx, R.color.primary))
                }
                lp.setMargins(0, dp(ctx, 14), 0, dp(ctx, 8))
                tv.layoutParams = lp
                HeaderHolder(tv)
            } else {
                RowHolder(buildRowView(ctx), lp)
            }
        }

        override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
            when (val item = items[position]) {
                is ListItem.Header -> (holder as HeaderHolder).tv.text = item.title.uppercase()
                is ListItem.Row -> (holder as RowHolder).bind(item.finding)
            }
        }

        private fun buildRowView(ctx: Context): LinearLayout {
            val row = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                background = ContextCompat.getDrawable(ctx, R.drawable.bg_card)
                setPadding(dp(ctx, 14), dp(ctx, 12), dp(ctx, 14), dp(ctx, 12))
            }
            val badge = TextView(ctx).apply {
                id = R.id.badge
                textSize = 11f
                setTypeface(null, Typeface.BOLD)
                gravity = Gravity.CENTER
                setPadding(dp(ctx, 8), dp(ctx, 4), dp(ctx, 8), dp(ctx, 4))
                background = ContextCompat.getDrawable(ctx, R.drawable.bg_badge)
            }
            row.addView(badge)
            val texts = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(ctx, 12), 0, 0, 0)
            }
            val title = TextView(ctx).apply {
                id = R.id.row_title
                textSize = 15f
                setTypeface(null, Typeface.BOLD)
                setTextColor(ContextCompat.getColor(ctx, R.color.text_primary))
            }
            val evidence = TextView(ctx).apply {
                id = R.id.row_evidence
                textSize = 12f
                setTextColor(ContextCompat.getColor(ctx, R.color.text_secondary))
                setPadding(0, dp(ctx, 3), 0, 0)
            }
            texts.addView(title)
            texts.addView(evidence)
            row.addView(texts, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            return row
        }

        private fun dp(ctx: Context, value: Int): Int =
            TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), ctx.resources.displayMetrics).toInt()

        class HeaderHolder(val tv: TextView) : RecyclerView.ViewHolder(tv)

        class RowHolder(val view: View, lp: RecyclerView.LayoutParams) : RecyclerView.ViewHolder(view) {
            init {
                lp.bottomMargin = dp(view.context, 10)
                view.layoutParams = lp
            }

            fun bind(f: Finding) {
                val ctx = view.context
                val badge = view.findViewById<TextView>(R.id.badge)
                val title = view.findViewById<TextView>(R.id.row_title)
                val evidence = view.findViewById<TextView>(R.id.row_evidence)
                val (res, bgRes, label) = when (f.status) {
                    Status.PASS -> Triple(R.color.status_pass, R.color.status_pass_bg, "完美")
                    Status.WARN -> Triple(R.color.status_warn, R.color.status_warn_bg, "可疑")
                    Status.FAIL -> Triple(R.color.status_fail, R.color.status_fail_bg, "危险")
                    Status.UNKNOWN -> Triple(R.color.status_unknown, R.color.status_unknown_bg, "未知")
                }
                badge.text = label
                badge.setTextColor(ContextCompat.getColor(ctx, res))
                badge.background?.mutate()?.let { d ->
                    if (d is GradientDrawable) d.setColor(ContextCompat.getColor(ctx, bgRes))
                }
                title.text = f.title
                evidence.text = "${f.id} · ${f.evidence}"
                evidence.visibility = if (f.evidence.isBlank()) View.GONE else View.VISIBLE
            }

            companion object {
                private fun dp(ctx: Context, value: Int): Int =
                    TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), ctx.resources.displayMetrics).toInt()
            }
        }
    }
}
