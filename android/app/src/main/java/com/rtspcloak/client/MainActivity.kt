package com.rtspcloak.client

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.TextView

// Simple ByeDPI-style screen: server and PSK fields, one button.
class MainActivity : Activity() {

    private lateinit var serverField: EditText
    private lateinit var pskField: EditText
    private lateinit var cipherField: EditText
    private lateinit var shapeField: EditText
    private lateinit var toggle: Button
    private lateinit var status: TextView

    private val prefs by lazy { getSharedPreferences("cfg", Context.MODE_PRIVATE) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        serverField = findViewById(R.id.server)
        pskField = findViewById(R.id.psk)
        cipherField = findViewById(R.id.cipher)
        shapeField = findViewById(R.id.shape)
        toggle = findViewById(R.id.toggle)
        status = findViewById(R.id.status)

        serverField.setText(prefs.getString("server", ""))
        pskField.setText(prefs.getString("psk", ""))
        cipherField.setText(prefs.getString("cipher", "chacha20-ietf-poly1305"))
        shapeField.setText(prefs.getString("shape", "0"))

        toggle.setOnClickListener {
            if (CloakVpnService.running) {
                stopVpn()
            } else {
                prefs.edit()
                    .putString("server", serverField.text.toString().trim())
                    .putString("psk", pskField.text.toString())
                    .putString("cipher", cipherField.text.toString().trim())
                    .putString("shape", shapeField.text.toString().trim())
                    .apply()
                prepareAndStart()
            }
        }
        refresh()
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun refresh() {
        if (CloakVpnService.running) {
            status.text = getString(R.string.status_connected)
            toggle.text = getString(R.string.btn_disconnect)
        } else {
            status.text = getString(R.string.status_disconnected)
            toggle.text = getString(R.string.btn_connect)
        }
    }

    private fun prepareAndStart() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            startActivityForResult(intent, 1)
        } else {
            onActivityResult(1, Activity.RESULT_OK, null)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 1 && resultCode == Activity.RESULT_OK) {
            val i = Intent(this, CloakVpnService::class.java)
                .setAction(CloakVpnService.ACTION_START)
                .putExtra(CloakVpnService.EXTRA_SERVER, serverField.text.toString().trim())
                .putExtra(CloakVpnService.EXTRA_PSK, pskField.text.toString())
                .putExtra(CloakVpnService.EXTRA_CIPHER, cipherField.text.toString().trim())
                .putExtra(CloakVpnService.EXTRA_SHAPE, shapeField.text.toString().trim().toIntOrNull() ?: 0)
            startService(i)
            status.postDelayed({ refresh() }, 800)
        }
    }

    private fun stopVpn() {
        startService(
            Intent(this, CloakVpnService::class.java).setAction(CloakVpnService.ACTION_STOP)
        )
        status.postDelayed({ refresh() }, 500)
    }
}
