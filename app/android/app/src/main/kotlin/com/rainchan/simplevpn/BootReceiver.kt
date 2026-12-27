package com.rainchan.simplevpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        // Without the permission only the user can start the VPN.
        if (Store(context).startOnBoot && VpnService.prepare(context) == null) TunnelService.start(context)
    }
}
