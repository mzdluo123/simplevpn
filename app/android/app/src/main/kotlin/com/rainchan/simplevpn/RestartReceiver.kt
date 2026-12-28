package com.rainchan.simplevpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

/** Brings the tunnel back after a reboot, if the user chose that, and after an update of the app. */
class RestartReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val store = Store(context)
        val wanted =
            when (intent.action) {
                Intent.ACTION_BOOT_COMPLETED -> store.startOnBoot
                // The system killed the tunnel for the update without telling it.
                Intent.ACTION_MY_PACKAGE_REPLACED -> store.connected
                else -> return
            }
        // Without the permission only the user can start the VPN.
        if (wanted && VpnService.prepare(context) == null) {
            TunnelService.start(context)
        } else if (TunnelCore.status() == null) {
            // After a reboot the old value no longer counts, unless the user was faster.
            store.connected = false
        }
    }
}
