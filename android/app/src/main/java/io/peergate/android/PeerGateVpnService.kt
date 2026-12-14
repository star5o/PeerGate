package io.peergate.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import mobile.Client
import mobile.Mobile
import mobile.SocketProtector
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors

/**
 * PeerGateVpnService runs the Go wireguard-go + PeerGateBind + AuditingTUN engine via gomobile.
 * Crucially, it ONLY routes the network's custom overlay CIDR (e.g. 10.8.0.0/24) and NEVER
 * sets a default route or overrides system DNS.
 */
class PeerGateVpnService : VpnService() {

    companion object {
        const val ACTION_START = "io.peergate.android.START"
        const val ACTION_STOP = "io.peergate.android.STOP"
        const val ACTION_SET_MODE = "io.peergate.android.SET_MODE"
        const val ACTION_PROBE = "io.peergate.android.PROBE"
        const val EXTRA_MODE = "mode"
        private const val CHANNEL_ID = "peergate_vpn"
        private const val NOTIF_ID = 31080
        private const val TAG = "PeerGateVpn"

        @Volatile
        var sharedClient: Client? = null
            private set

        @Volatile
        var isVpnRunning: Boolean = false
            private set

        @Volatile
        var lastServiceError: String = ""
            private set

        fun getOrCreateClient(ctx: Context, protector: SocketProtector? = null): Client {
            sharedClient?.let { return it }
            val stateFile = File(ctx.filesDir, "peergate_state.json").absolutePath
            val c = Mobile.newClient(stateFile, protector)
            sharedClient = c
            return c
        }
    }

    private val executor = Executors.newSingleThreadExecutor()
    private var tunPfd: ParcelFileDescriptor? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> executor.execute { stopTunnel() }
            ACTION_SET_MODE -> {
                val mode = intent.getStringExtra(EXTRA_MODE) ?: "auto"
                executor.execute {
                    try {
                        sharedClient?.setMode(mode)
                    } catch (e: Exception) {
                        Log.e(TAG, "setMode failed", e)
                    }
                }
            }
            ACTION_PROBE -> executor.execute { sharedClient?.triggerProbe() }
            else -> executor.execute { startTunnel() }
        }
        return START_STICKY
    }

    private fun startTunnel() {
        try {
            lastServiceError = ""
            ensureNotificationChannel()
            startForeground(NOTIF_ID, buildNotification("正在连接 PeerGate..."))

            val stateFile = File(filesDir, "peergate_state.json").absolutePath
            // Re-bind Go client with active VpnService.protect(fd) callback.
            sharedClient?.stop()
            val client = Mobile.newClient(stateFile, SocketProtector { fd -> protect(fd.toInt()) })
            sharedClient = client

            // Pull latest custom CIDR + overlay IP from control plane (or offline cache).
            val cfgJson = client.prepareConfigJSON()
            val cfg = JSONObject(cfgJson)
            val overlayIP = cfg.getString("overlay_ip")
            val networkCIDR = cfg.getString("network_cidr") // Dynamic custom private CIDR!
            val parts = networkCIDR.split("/")
            val netAddr = parts[0]
            val prefixLen = parts.getOrNull(1)?.toIntOrNull() ?: 24

            val builder = Builder()
                .setSession("PeerGate")
                .setMtu(1280)
                .addAddress(overlayIP, prefixLen)
                .addRoute(netAddr, prefixLen) // Strictly ONLY overlay CIDR + approved peer subnets; NO 0.0.0.0/0, NO DNS!

            val peersArr = cfg.optJSONArray("peers")
            if (peersArr != null) {
                for (i in 0 until peersArr.length()) {
                    val peerObj = peersArr.optJSONObject(i) ?: continue
                    val routesArr = peerObj.optJSONArray("approved_routes") ?: continue
                    for (j in 0 until routesArr.length()) {
                        val sub = routesArr.optString(j)
                        val sp = sub.split("/")
                        val sAddr = sp.getOrNull(0) ?: continue
                        val sLen = sp.getOrNull(1)?.toIntOrNull() ?: continue
                        if (sLen in 8..32) {
                            try {
                                builder.addRoute(sAddr, sLen)
                            } catch (_: Exception) {
                            }
                        }
                    }
                }
            }

            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: Exception) {
            }

            tunPfd?.close()
            val pfd = builder.establish() ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
            tunPfd = pfd
            val detachedFd = pfd.detachFd()
            tunPfd = null

            client.startWithTUNFd(detachedFd.toLong(), 1280L)
            isVpnRunning = true
            registerNetworkWatcher()

            val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            nm.notify(NOTIF_ID, buildNotification("已连接 · $overlayIP ($networkCIDR)"))
        } catch (e: Exception) {
            Log.e(TAG, "startTunnel failed", e)
            lastServiceError = e.message ?: "启动失败"
            isVpnRunning = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun stopTunnel() {
        unregisterNetworkWatcher()
        try {
            sharedClient?.stop()
        } catch (_: Exception) {
        }
        try {
            tunPfd?.close()
        } catch (_: Exception) {
        }
        tunPfd = null
        isVpnRunning = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun registerNetworkWatcher() {
        unregisterNetworkWatcher()
        val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                // Trigger immediate direct LAN probe when switching Wi-Fi <-> 5G!
                executor.execute { sharedClient?.triggerProbe() }
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        try {
            cm.registerNetworkCallback(req, cb)
            netCallback = cb
        } catch (_: Exception) {
        }
    }

    private fun unregisterNetworkWatcher() {
        val cb = netCallback ?: return
        netCallback = null
        val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        try {
            cm.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    override fun onDestroy() {
        stopTunnel()
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(CHANNEL_ID, "PeerGate 隧道状态", NotificationManager.IMPORTANCE_LOW)
            val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, PeerGateVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_vp_phone_call)
            .setContentTitle("PeerGate")
            .setContentText(text)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(0, "断开", stopIntent)
            .build()
    }
}
