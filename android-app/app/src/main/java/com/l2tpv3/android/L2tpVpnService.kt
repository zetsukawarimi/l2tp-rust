package com.l2tpv3.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat

/**
 * VPN service that owns the TUN interface and hands its file descriptor to the
 * Rust core (see [NativeBridge]). The tunnel only carries traffic for the
 * configured tunnel subnet; everything else stays on the normal network.
 */
class L2tpVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null

    override fun onCreate() {
        super.onCreate()
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            else -> {
                val host = intent?.getStringExtra(EXTRA_HOST) ?: DEFAULT_HOST
                val port = intent?.getIntExtra(EXTRA_PORT, DEFAULT_PORT) ?: DEFAULT_PORT
                val localIp = intent?.getStringExtra(EXTRA_LOCAL_IP) ?: DEFAULT_LOCAL_IP
                val localMac = intent?.getStringExtra(EXTRA_LOCAL_MAC) ?: DEFAULT_LOCAL_MAC
                startTunnel(host, port, localIp, localMac)
                return START_STICKY
            }
        }
    }

    private fun startTunnel(host: String, port: Int, localIp: String, localMac: String) {
        startForegroundCompat()
        try {
            val builder = Builder()
                .setSession("L2TPv3")
                .setMtu(1500)
                .addAddress(localIp, 24)
                .addRoute("10.0.0.0", 24) // route the tunnel subnet only
            val pfd = builder.establish()
            if (pfd == null) {
                android.util.Log.e(TAG, "establish() returned null (permission not granted?)")
                stopSelf()
                return
            }
            tunInterface = pfd
            val ok = NativeBridge.startTunnel(pfd.fd, host, port, localIp, localMac)
            if (!ok) {
                android.util.Log.e(TAG, "NativeBridge.startTunnel failed")
                pfd.close()
                tunInterface = null
                stopSelf()
            }
        } catch (e: Exception) {
            android.util.Log.e(TAG, "startTunnel failed", e)
            stopSelf()
        }
    }

    private fun stopTunnel() {
        try {
            NativeBridge.stopTunnel()
        } catch (e: Exception) {
            android.util.Log.e(TAG, "stopTunnel failed", e)
        }
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        stopSelf()
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    private fun startForegroundCompat() {
        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("L2TPv3")
            .setContentText("Tunnel active")
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIF_ID,
                notification,
                android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "L2TPv3",
                NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java)
                ?.createNotificationChannel(channel)
        }
    }

    companion object {
        private const val TAG = "L2tpVpnService"
        const val ACTION_START = "com.l2tpv3.android.START"
        const val ACTION_STOP = "com.l2tpv3.android.STOP"
        const val EXTRA_HOST = "host"
        const val EXTRA_PORT = "port"
        const val EXTRA_LOCAL_IP = "local_ip"
        const val EXTRA_LOCAL_MAC = "local_mac"

        private const val DEFAULT_HOST = "192.168.1.100"
        private const val DEFAULT_PORT = 1701
        private const val DEFAULT_LOCAL_IP = "10.0.0.2"
        private const val DEFAULT_LOCAL_MAC = "02:00:00:00:00:02"

        private const val CHANNEL_ID = "l2tpv3"
        private const val NOTIF_ID = 1
    }
}
