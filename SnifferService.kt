package com.kiradevx.sniffer

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.net.*
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import java.io.InputStream
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets

class SnifferService : VpnService() {

    private val TAG = "SnifferService"
    private var mBuilder: Builder? = null
    private var mSession: VpnSession? = null
    private var inputStream: InputStream? = null
    private var outputStream: ParcelFileDescriptor.AutoCloseOutputStream? = null

    companion object {
        const val CHANNEL_ID = "SnifferChannel"
        const val NOTIFICATION_ID = 1
    }

    override fun onCreate() {
        super.onCreate()
        setupNotification()
    }

    override fun onStartCommand(intent: android.content.Intent?, flags: Int, startId: Int): Int {
        return START_STICKY
    }

    override fun onRevoke() {
        Log.i(TAG, "VPN Revoked")
        stopSelf()
    }

    override fun onLowMemory() {
        super.onLowMemory()
        stopSelf()
    }

    private fun setupNotification() {
        val channel = NotificationChannel(CHANNEL_ID, "Packet Sniffer", NotificationManager.IMPORTANCE_LOW)
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.createNotificationChannel(channel)

        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Sniffer Active")
            .setContentText("Capturing packets...")
            .setSmallIcon(android.R.drawable.ic_menu_info_details)
            .build()

        startForeground(NOTIFICATION_ID, notification)
    }

    override fun onServiceConnected() {
        // Setup the VPN interface
        mBuilder = Builder()
            .addAddress("192.168.0.2", 30) // Local IP
            .addRoute("0.0.0.0", 0)         // Route all traffic
            .setMtu(1500)
            .addDnsServer("8.8.8.8")
            .addDisallowedApplication(packageName) // Don't loop our own traffic

        try {
            mSession = mBuilder!!.establish() ?: throw Exception("Failed to establish VPN")
            
            // Start the capture thread
            Thread { runCaptureLoop() }.start()
        } catch (e: Exception) {
            Log.e(TAG, "Error starting VPN", e)
            stopSelf()
        }
    }

    private fun runCaptureLoop() {
        try {
            val fd = mSession?.fileDescriptor
            if (fd == null) return

            inputStream = ParcelFileDescriptor.fromSocket(fd).inputStream
            outputStream = ParcelFileDescriptor.fromSocket(fd).outputStream
            
            val buffer = ByteArray(32767) // Buffer size for reading

            while (true) {
                val bytesRead = inputStream?.read(buffer) ?: break
                if (bytesRead > 0) {
                    processPacket(buffer, bytesRead)
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Capture Loop Error", e)
        } finally {
            inputStream?.close()
            outputStream?.close()
        }
    }

    private fun processPacket(data: ByteArray, length: Int) {
        // We look at the first few bytes to decide how to parse
        val hexPrefix = String(data.copyOfRange(0, minOf(4, length)), StandardCharsets.US_ASCII).trim()
        
        // 1. Check for Free Fire Style Binary Packets (UDP/TCP specific headers)
        // Based on your packets.py: '0515', '0514', '0801' are common prefixes
        if (hexPrefix.contains("0515") || hexPrefix.contains("0514") || hexPrefix.contains("0801")) {
            decodeBinaryPacket(data, length)
        } else {
            // 2. Standard HTTP/HTTPS Traffic
            // Note: Without root, we can't easily decrypt TLS inside the socket without 
            // installing a custom CA cert in the user's trust store. 
            // Here we log the raw payload or try to find Host headers.
            logPacket("Generic TCP/UDP", data, length)
        }
    }

    private fun decodeBinaryPacket(data: ByteArray, length: Int) {
        try {
            // Create a ByteBuffer to manipulate the data easily
            val buf = ByteBuffer.wrap(data, 0, length)
            
            // Example: If the packet starts with '0515', it might be an auth or game state packet
            // We pass the raw bytes to our Java decoder helper
            PacketDecoder.logRawHex("FF_Binary_Packet", data, length)
            
            // Optional: Try to find specific fields like Team ID or Emote ID
            // Field 61 (Ghost) often appears in FF packets
            if (length > 10) {
                // Simple heuristic: Look for known byte patterns if needed
                // For now, we just log the Hex dump which is universal
            }
        } catch (e: Exception) {
            Log.e(TAG, "Binary Decode Error", e)
        }
    }

    private fun logPacket(tag: String, data: ByteArray, length: Int) {
        val hexString = PacketDecoder.bytesToHex(data, length)
        Log.d(TAG, "$tag: $hexString")
        
        // You can also write this to a file or send it to the UI via LocalBroadcastManager
        // For this simple example, we just log to Logcat
    }
}
