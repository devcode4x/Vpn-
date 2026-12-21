package com.kiradevx.sniffer

import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {

    private lateinit var btnStart: Button
    private lateinit var tvStatus: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main) // Make sure you have a basic layout file or set content manually

        // Simple UI setup
        btnStart = Button(this).apply {
            text = "START CAPTURE"
            setOnClickListener { startVpn() }
        }
        
        tvStatus = TextView(this).apply {
            text = "Status: Offline"
            textSize = 18f
        }

        setContentView(btnStart) // Just showing the button for simplicity
        // In a real app, you'd add the TextView to a LinearLayout
        
        checkPermissions()
    }

    private fun checkPermissions() {
        if (!Settings.Security.getInt(contentResolver, Settings.Security.ALLOW_MOUNT_PARENT_FILESYSTEM, 0) == 1) {
             // This is just a placeholder for checking if root/vpn is allowed
             Toast.makeText(this, "Ensure VPN permission is granted when prompted", Toast.LENGTH_LONG).show()
        }
    }

    private fun startVpn() {
        val intent = Intent(this, SnifferService::class.java)
        // Start the foreground service
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        tvStatus.text = "Status: Capturing..."
    }
}
