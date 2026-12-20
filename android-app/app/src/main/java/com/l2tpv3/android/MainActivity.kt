package com.l2tpv3.android

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast

/**
 * Minimal host UI for the L2TPv3 tunnel: edit server/local addresses, tap
 * Connect to bring up the VpnService (which owns the TUN and hands the fd to
 * the Rust core). This is intentionally small; the tunnel logic lives in Rust.
 */
class MainActivity : Activity() {

    private lateinit var btnConnect: Button
    private lateinit var statusText: TextView
    private lateinit var hostEdit: EditText
    private lateinit var portEdit: EditText
    private lateinit var ipEdit: EditText
    private lateinit var macEdit: EditText

    private var connected = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        hostEdit = findViewById(R.id.server_host)
        portEdit = findViewById(R.id.server_port)
        ipEdit = findViewById(R.id.local_ip)
        macEdit = findViewById(R.id.local_mac)
        btnConnect = findViewById(R.id.button_connect)
        statusText = findViewById(R.id.status)

        btnConnect.setOnClickListener { onToggleConnect() }
    }

    private fun onToggleConnect() {
        if (connected) {
            stopVpn()
            return
        }
        // VpnService.prepare() returns a permission-intent if the user has not
        // yet approved VPN for this app, or null if already granted.
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(prepare, REQ_VPN_PERMISSION)
        } else {
            startVpn()
        }
    }

    @Deprecated("startActivityForResult is fine here; we only need the result code")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_PERMISSION) {
            if (resultCode == RESULT_OK) {
                startVpn()
            } else {
                Toast.makeText(this, "VPN permission denied", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun startVpn() {
        val host = hostEdit.text.toString().trim()
        val port = portEdit.text.toString().toIntOrNull() ?: 1701
        val localIp = ipEdit.text.toString().trim()
        val localMac = macEdit.text.toString().trim()

        val intent = Intent(this, L2tpVpnService::class.java).apply {
            action = L2tpVpnService.ACTION_START
            putExtra(L2tpVpnService.EXTRA_HOST, host)
            putExtra(L2tpVpnService.EXTRA_PORT, port)
            putExtra(L2tpVpnService.EXTRA_LOCAL_IP, localIp)
            putExtra(L2tpVpnService.EXTRA_LOCAL_MAC, localMac)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        connected = true
        btnConnect.text = "Disconnect"
        statusText.text = "Connecting…"
    }

    private fun stopVpn() {
        val intent = Intent(this, L2tpVpnService::class.java).apply {
            action = L2tpVpnService.ACTION_STOP
        }
        startService(intent)
        connected = false
        btnConnect.text = "Connect"
        statusText.text = "Disconnected"
    }

    companion object {
        private const val REQ_VPN_PERMISSION = 100
    }
}
