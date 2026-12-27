package com.example.nativecheck.checks

/** 读取系统属性（android.os.SystemProperties 是隐藏 API，用反射访问）。 */
object Props {
    private val getMethod by lazy {
        runCatching {
            Class.forName("android.os.SystemProperties")
                .getMethod("get", String::class.java, String::class.java)
        }.getOrNull()
    }

    fun get(key: String, def: String = ""): String =
        getMethod?.let { m -> runCatching { m.invoke(null, key, def) as String }.getOrDefault(def) }
            ?: def
}
