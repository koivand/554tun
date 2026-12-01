package com.rtspcloak.client

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import cloaktun.Cloaktun
import cloaktun.Protector

// VpnService: creates the TUN interface and hands its fd to the Go library
// (cloaktun), which drives all traffic through the encrypted RTSP/RTP tunnel.
class CloakVpnService : VpnService(), Protector {

    private var tun: ParcelFileDescriptor? = null

    companion object {
        const val ACTION_START = "com.rtspcloak.client.START"
        const val ACTION_STOP = "com.rtspcloak.client.STOP"
        const val EXTRA_SERVER = "server"
        const val EXTRA_PSK = "psk"
        const val EXTRA_CIPHER = "cipher"
        const val EXTRA_SHAPE = "shape_kbps"
        const val CHANNEL = "cloak_vpn"
        @Volatile var running = false
    }

    // Protector: keep the socket going out to the server from looping into the VPN.
    override fun protect(fd: Int): Boolean = super<VpnService>.protect(fd)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            return START_NOT_STICKY
        }
        val server = intent?.getStringExtra(EXTRA_SERVER) ?: return START_NOT_STICKY
        val psk = intent.getStringExtra(EXTRA_PSK) ?: return START_NOT_STICKY
        val cipher = intent.getStringExtra(EXTRA_CIPHER) ?: "aes-256-gcm"
        val shapeKbps = intent.getIntExtra(EXTRA_SHAPE, 0)
        startTunnel(server, psk, cipher, shapeKbps)
        return START_STICKY
    }

    private fun startTunnel(server: String, psk: String, cipher: String, shapeKbps: Int) {
        if (running) return
        startForeground(1, buildNotification())

        val builder = Builder()
            .setSession("rtspcloak")
            .setMtu(1500)
            .addAddress("10.111.0.2", 32)
            .addDnsServer("1.1.1.1")
            .addDnsServer("8.8.8.8")
            .addRoute("0.0.0.0", 0)
        // Capture IPv6 too — otherwise on IPv6 networks traffic and DNS would
        // leak outside the tunnel (real IP + destination in the clear). Routing
        // ::/0 means: if something v6 cannot pass the tunnel it breaks
        // (fail-closed) instead of leaking. A v6 address on the TUN is required,
        // otherwise the ::/0 route is not applied.
        try {
            builder.addAddress("fd00:111::2", 128)
            builder.addRoute("::", 0)
        } catch (_: Exception) {}
        // Do not route our own app through the TUN (so the socket to the server
        // goes around the TUN, on top of protect) — optional:
        try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}

        val pfd = builder.establish() ?: run {
            stopSelf(); return
        }
        tun = pfd
        try {
            Cloaktun.start(server, psk, cipher, pfd.detachFd(), 1500, shapeKbps, this)
            running = true
        } catch (e: Exception) {
            stopTunnel()
        }
    }

    private fun stopTunnel() {
        try { Cloaktun.stop() } catch (_: Exception) {}
        running = false
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL, getString(R.string.notif_channel),
                    NotificationManager.IMPORTANCE_LOW)
            )
        }
        val stopIntent = PendingIntent.getService(
            this, 0,
            Intent(this, CloakVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL)
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(getString(R.string.notif_text))
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .addAction(0, getString(R.string.btn_disconnect), stopIntent)
            .setOngoing(true)
            .build()
    }
}
