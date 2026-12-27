package com.example.nativecheck

import android.os.Bundle
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView

/**
 * 主界面：一个按钮触发扫描，结果以列表分组展示。
 * 刻意保持简单；后续可换成 Compose。
 */
class MainActivity : AppCompatActivity() {

    private lateinit var summary: TextView
    private lateinit var recycler: RecyclerView
    private val scanner = Scanner()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 48, 32, 32)
        }

        summary = TextView(this).apply {
            text = getString(R.string.tap_to_scan)
            textSize = 16f
        }
        root.addView(
            summary,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            )
        )

        val button = androidx.appcompat.widget.AppCompatButton(this).apply {
            text = getString(R.string.scan)
            setOnClickListener { runScan() }
        }
        root.addView(
            button,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = 24 }
        )

        recycler = RecyclerView(this).apply {
            layoutManager = LinearLayoutManager(this@MainActivity)
            adapter = FindingAdapter(emptyList())
        }
        root.addView(
            recycler,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
            ).apply { topMargin = 24 }
        )

        setContentView(ScrollView(this).apply { addView(root) })
    }

    private fun runScan() {
        summary.text = getString(R.string.scanning)
        Thread {
            val results = scanner.scan(this)
            runOnUiThread {
                recycler.adapter = FindingAdapter(results)
                val fails = results.count { it.status == com.example.nativecheck.Status.FAIL }
                val warns = results.count { it.status == com.example.nativecheck.Status.WARN }
                summary.text = getString(R.string.summary_format, results.size, fails, warns)
            }
        }.start()
    }
}

/** 简单的结果列表适配器。 */
class FindingAdapter(private val items: List<Finding>) :
    RecyclerView.Adapter<FindingAdapter.VH>() {

    class VH(val text: TextView) : RecyclerView.ViewHolder(text)

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
        val tv = TextView(parent.context).apply {
            setPadding(0, 24, 0, 24)
            textSize = 13f
        }
        return VH(tv)
    }

    override fun getItemCount() = items.size

    override fun onBindViewHolder(holder: VH, position: Int) {
        val f = items[position]
        holder.text.text = buildString {
            append("[${f.status}] ")
            append(f.category).append(" · ").append(f.title)
            append('\n').append(f.evidence)
        }
    }
}
