package com.rainchan.simplevpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.RemoteCallbackList
import org.json.JSONArray
import org.json.JSONObject

/** Owns the virtual interface and the Rust core. */
class TunnelService : VpnService() {
    private lateinit var store: Store
    private val clients = RemoteCallbackList<ITunnelCallback>()

    /** Serializes everything that changes the tunnel or the servers, which arrives on different threads. */
    private val lock = Any()

    /** Whether there is a tunnel, which always leads to the selected server. */
    private var running = false

    override fun onCreate() {
        super.onCreate()
        store = Store(this)
        val channel =
            NotificationChannel(CHANNEL, getString(R.string.channel_name), NotificationManager.IMPORTANCE_LOW)
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    /**
     * Called by the interface, at boot, by the system for "always-on VPN", and with a null intent
     * after the system killed the process.
     */
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            return START_NOT_STICKY
        }
        // Required within seconds of startForegroundService(), even if starting fails.
        enterForeground()
        if (startTunnel()) return START_STICKY
        leaveForeground()
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent): IBinder? = if (intent.action == ACTION_BIND) binder else super.onBind(intent)

    /** The user switched the VPN off in the system settings, or another VPN took over. */
    override fun onRevoke() = stopTunnel()

    override fun onDestroy() {
        stopTunnel()
        clients.kill()
        super.onDestroy()
    }

    private fun startTunnel(): Boolean = synchronized(lock) { running || connect() }

    /** Connects to the selected server. The caller holds [lock], and there is no tunnel. */
    private fun connect(): Boolean {
        val server = store.servers.selected ?: return false
        val config = config(server) ?: return false
        // Null means that the user withdrew the permission.
        val tun = establish() ?: return false
        if (!TunnelCore.start(config, Callbacks(server))) {
            tun.close()
            return false
        }
        running = true
        store.connected = true
        TunnelCore.attachFd(tun.detachFd())
        networks.start()
        screen.start()
        return true
    }

    /** The caller holds [lock]. */
    private fun disconnect() {
        if (!running) return
        running = false
        store.connected = false
        screen.stop()
        networks.stop()
        TunnelCore.stop()
    }

    private fun stopTunnel() {
        synchronized(lock) { disconnect() }
        leaveForeground()
        publish(currentStatus())
    }

    private fun establish() =
        Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(MTU)
            .addAddress("198.18.0.1", 32)
            .addAddress("fc00::1", 128)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer("198.18.0.2")
            // The core's own connections stay outside, so its sockets need no protect().
            .addDisallowedApplication(packageName)
            .setConfigureIntent(openApp())
            .apply { if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) setMetered(false) }
            .establish()

    /** Null if this device is not signed in to the server. */
    private fun config(server: String): String? {
        val profile = store.profile(server) ?: return null
        return JSONObject()
            .put("profile", JSONObject(profile))
            .put("app_version", BuildConfig.VERSION_NAME)
            .put("mtu", MTU)
            .toString()
    }

    /** A tunnel only ever stores the profile of the server that it was started for. */
    private inner class Callbacks(private val server: String) : TunnelCore.Callbacks {
        override fun onStatus(json: String) = publish(json)

        override fun onProfile(json: String) = store.saveProfile(server, json)
    }

    private fun currentStatus(): String {
        TunnelCore.status()?.let { return it }
        val username = store.servers.selected?.let(::username)
        return JSONObject()
            .put("state", if (username == null) "signedOut" else "disconnected")
            .put("username", username ?: JSONObject.NULL)
            .toString()
    }

    /** Null if this device is not signed in to the server. */
    private fun username(server: String): String? = store.profile(server)?.let { JSONObject(it).getString("username") }

    private fun publish(json: String) {
        synchronized(clients) {
            repeat(clients.beginBroadcast()) { index ->
                runCatching { clients.getBroadcastItem(index).onStatus(json) }
            }
            clients.finishBroadcast()
        }
    }

    /** Follows the network below the VPN: this app is excluded, so its default network is that one. */
    private val networks =
        object : ConnectivityManager.NetworkCallback() {
            private var current: Network? = null
            private var type = TunnelCore.NETWORK_OTHER

            private val manager
                get() = getSystemService(ConnectivityManager::class.java)

            fun start() {
                current = null
                if (manager.activeNetwork == null) TunnelCore.setNetwork(false, TunnelCore.NETWORK_OTHER)
                manager.registerDefaultNetworkCallback(this)
            }

            fun stop() = manager.unregisterNetworkCallback(this)

            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                val newType =
                    when {
                        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> TunnelCore.NETWORK_WIFI
                        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> TunnelCore.NETWORK_CELLULAR
                        else -> TunnelCore.NETWORK_OTHER
                    }
                // Also called for signal strength and similar, which must not cut connections.
                if (network == current && newType == type) return
                current = network
                type = newType
                TunnelCore.setNetwork(true, newType)
            }

            override fun onLost(network: Network) {
                if (network != current) return
                current = null
                TunnelCore.setNetwork(false, type)
            }
        }

    private val screen =
        object : BroadcastReceiver() {
            fun start() {
                val filter = IntentFilter(Intent.ACTION_SCREEN_ON).apply { addAction(Intent.ACTION_SCREEN_OFF) }
                registerReceiver(this, filter)
                apply(getSystemService(PowerManager::class.java).isInteractive)
            }

            fun stop() = unregisterReceiver(this)

            override fun onReceive(context: Context, intent: Intent) = apply(intent.action == Intent.ACTION_SCREEN_ON)

            fun apply(interactive: Boolean) = TunnelCore.setInteractive(interactive || !store.powerSaving)
        }

    private val binder =
        object : ITunnelService.Stub() {
            override fun register(callback: ITunnelCallback) {
                clients.register(callback)
            }

            override fun unregister(callback: ITunnelCallback) {
                clients.unregister(callback)
            }

            override fun status() = currentStatus()

            override fun login(
                username: String,
                password: String,
                deviceName: String,
                replaceDevice: String?,
            ): String? {
                val servers = store.servers
                val server = servers.find(servers.selected ?: return error("bad_bootstrap"))
                val device =
                    JSONObject().put("name", deviceName).put("platform", "android").putOpt("replace", replaceDevice)
                val result =
                    TunnelCore.login(server.bootstrap, username, password, device.toString(), Callbacks(server.id))
                val answer = JSONObject(result ?: return error("internal"))
                answer.optJSONObject("error")?.let { return it.toString() }
                store.saveProfile(server.id, answer.getJSONObject("profile").toString())
                publish(currentStatus())
                return null
            }

            override fun logout() {
                synchronized(lock) {
                    store.servers.selected?.let { server ->
                        // The local key goes away even if the server cannot be reached.
                        config(server)?.let { TunnelCore.logout(it, Callbacks(server)) }
                        store.deleteProfile(server)
                    }
                    disconnect()
                }
                stopTunnel()
            }

            override fun servers(): String {
                val servers = store.servers
                val all = JSONArray()
                for (server in servers.all) {
                    all.put(
                        JSONObject()
                            .put("id", server.id)
                            .putOpt("name", server.name)
                            .put("address", server.address)
                            .putOpt("username", username(server.id))
                    )
                }
                return JSONObject().putOpt("selected", servers.selected).put("servers", all).toString()
            }

            override fun addServer(bootstrap: String): String? {
                val id = store.addServer(TunnelCore.parseBootstrap(bootstrap) ?: return null)
                publish(currentStatus())
                return id
            }

            override fun renameServer(id: String, name: String?) {
                store.renameServer(id, name)
                publish(currentStatus())
            }

            override fun selectServer(id: String) {
                val connected =
                    synchronized(lock) {
                        if (id == store.servers.selected) return
                        store.selectServer(id)
                        val wasRunning = running
                        disconnect()
                        wasRunning && connect()
                    }
                if (connected) publish(currentStatus()) else stopTunnel()
            }

            override fun removeServer(id: String) {
                val config =
                    synchronized(lock) {
                        if (id == store.servers.selected) logout()
                        val config = config(id)
                        store.removeServer(id)
                        config
                    }
                publish(currentStatus())
                // Outside of the lock, because it takes a while and does not concern the tunnel.
                config?.let { TunnelCore.logout(it, Callbacks(id)) }
            }

            override fun probe(maxSeconds: Int): String = TunnelCore.probe(maxSeconds) ?: "[]"

            override fun logs(): String = TunnelCore.log().orEmpty()

            override fun startOnBoot() = store.startOnBoot

            override fun powerSaving() = store.powerSaving

            override fun updateSettings(startOnBoot: Boolean, powerSaving: Boolean) {
                store.startOnBoot = startOnBoot
                store.powerSaving = powerSaving
                screen.apply(getSystemService(PowerManager::class.java).isInteractive)
            }
        }

    private fun error(code: String) = JSONObject().put("code", code).toString()

    private fun openApp(): PendingIntent =
        PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    private fun enterForeground() {
        val notification =
            Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_tunnel)
                .setContentTitle(getString(R.string.notification_title))
                .setContentIntent(openApp())
                .setOngoing(true)
                .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIFICATION, notification)
        }
    }

    private fun leaveForeground() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    companion object {
        const val ACTION_BIND = "com.rainchan.simplevpn.BIND"
        private const val ACTION_STOP = "com.rainchan.simplevpn.STOP"
        private const val CHANNEL = "tunnel"
        private const val NOTIFICATION = 1

        /** A packet holds a whole frame of the tunnel, so nothing is split. */
        private const val MTU = 16444

        /** The VPN permission must have been granted. */
        fun start(context: Context) {
            context.startForegroundService(Intent(context, TunnelService::class.java))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, TunnelService::class.java).setAction(ACTION_STOP))
        }
    }
}
