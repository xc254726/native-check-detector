package com.example.nativecheck.checks

import android.content.Context
import android.content.pm.PackageManager
import android.provider.Settings
import com.example.nativecheck.Check
import com.example.nativecheck.Finding

/**
 * 监听类检测：检查系统中启用了哪些「监听 / 控制」能力。
 * 这些能力本身是系统正常功能，但被恶意软件滥用时会形成监听、录屏、远程控制。
 */
object ListenerHelper {
    /** 已启用的无障碍服务（AccessibilityService）数量与包名。 */
    fun accessibilityServices(context: Context): List<String> {
        return try {
            val enabled = Settings.Secure.getString(
                context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
            ) ?: return emptyList()
            enabled.split(':').map { it.trim() }.filter { it.isNotEmpty() }.map {
                it.substringBefore("/")
            }.distinct()
        } catch (_: Throwable) {
            emptyList()
        }
    }

    /** 已启用的通知监听服务。 */
    fun notificationListeners(context: Context): List<String> {
        return try {
            val enabled = Settings.Secure.getString(
                context.contentResolver, "enabled_notification_listeners"
            ) ?: return emptyList()
            enabled.split(':').map { it.trim() }.filter { it.isNotEmpty() }.map {
                it.substringBefore("/")
            }.distinct()
        } catch (_: Throwable) {
            emptyList()
        }
    }

    /** 正在运行 / 已启用的设备管理员。 */
    fun deviceAdmins(context: Context): List<String> {
        return try {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE)
                as? android.app.admin.DevicePolicyManager ?: return emptyList()
            dpm.activeAdmins?.mapNotNull { it.packageName }?.distinct() ?: emptyList()
        } catch (_: Throwable) {
            emptyList()
        }
    }

    /** 具有 SYSTEM_ALERT_WINDOW（悬浮窗）权限的应用。 */
    fun overlayApps(context: Context): List<String> {
        return try {
            val ops = context.getSystemService(Context.APP_OPS_SERVICE)
                as? android.app.AppOpsManager ?: return emptyList()
            val pm = context.packageManager
            val out = ArrayList<String>()
            @Suppress("DEPRECATION")
            val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
            for (app in installed) {
                val uid = app.uid
                val mode = if (android.os.Build.VERSION.SDK_INT >= 29) {
                    @Suppress("DEPRECATION")
                    ops.unsafeCheckOpNoThrow(
                        "android:system_alert_window", uid, app.packageName
                    )
                } else {
                    @Suppress("DEPRECATION")
                    ops.checkOpNoThrow(
                        "android:system_alert_window", uid, app.packageName
                    )
                }
                if (mode == android.app.AppOpsManager.MODE_ALLOWED) out.add(app.packageName)
            }
            out.distinct()
        } catch (_: Throwable) {
            emptyList()
        }
    }

    /** 正在使用 VPN 的包名（通过 ConnectivityManager 获取）。 */
    fun vpnPackages(context: Context): List<String> {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE)
                as? android.net.ConnectivityManager ?: return emptyList()
            val networks = cm.allNetworks
            val out = ArrayList<String>()
            for (n in networks) {
                val caps = cm.getNetworkCapabilities(n) ?: continue
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) {
                    val lp = cm.getLinkProperties(n)
                    lp?.interfaceName?.let { out.add(it) }
                }
            }
            out.distinct()
        } catch (_: Throwable) {
            emptyList()
        }
    }
}

/** 无障碍服务监听：被恶意软件利用可读取屏幕、自动点击。 */
class AccessibilityListenerCheck : Check {
    override val id = "listener.accessibility"
    override val title = "无障碍服务监听"
    override val category = "监听"

    override fun run(context: Context): Finding {
        val pkgs = ListenerHelper.accessibilityServices(context)
        return if (pkgs.isEmpty()) {
            Finding.pass(id, title, category, "no enabled accessibility service")
        } else {
            Finding.warn(id, title, category, "enabled: ${pkgs.joinToString()}")
        }
    }
}

/** 通知监听：可读取所有通知内容。 */
class NotificationListenerCheck : Check {
    override val id = "listener.notification"
    override val title = "通知监听"
    override val category = "监听"

    override fun run(context: Context): Finding {
        val pkgs = ListenerHelper.notificationListeners(context)
        return if (pkgs.isEmpty()) {
            Finding.pass(id, title, category, "no notification listener")
        } else {
            Finding.warn(id, title, category, "enabled: ${pkgs.joinToString()}")
        }
    }
}

/** 设备管理员：可锁屏、清数据、远程管理。 */
class DeviceAdminCheck : Check {
    override val id = "listener.device_admin"
    override val title = "设备管理员"
    override val category = "监听"

    override fun run(context: Context): Finding {
        val pkgs = ListenerHelper.deviceAdmins(context)
        return if (pkgs.isEmpty()) {
            Finding.pass(id, title, category, "no active device admin")
        } else {
            Finding.warn(id, title, category, "active: ${pkgs.joinToString()}")
        }
    }
}

/** 悬浮窗权限：可覆盖在其他应用上绘制界面（钓鱼、点击劫持）。 */
class OverlayPermissionCheck : Check {
    override val id = "listener.overlay"
    override val title = "悬浮窗权限"
    override val category = "监听"

    override fun run(context: Context): Finding {
        val pkgs = ListenerHelper.overlayApps(context)
        return if (pkgs.isEmpty()) {
            Finding.pass(id, title, category, "no overlay permission")
        } else {
            Finding.warn(id, title, category, "allowed: ${pkgs.joinToString()}")
        }
    }
}

/** VPN 监听：可转发或篡改全部网络流量。 */
class VpnListenerCheck : Check {
    override val id = "listener.vpn"
    override val title = "VPN 通道"
    override val category = "监听"

    override fun run(context: Context): Finding {
        val ifaces = ListenerHelper.vpnPackages(context)
        return if (ifaces.isEmpty()) {
            Finding.pass(id, title, category, "no active vpn")
        } else {
            Finding.warn(id, title, category, "vpn interfaces: ${ifaces.joinToString()}")
        }
    }
}
