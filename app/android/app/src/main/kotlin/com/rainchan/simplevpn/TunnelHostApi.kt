package com.rainchan.simplevpn

import android.Manifest
import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import io.flutter.plugin.common.BinaryMessenger
import java.util.concurrent.Executors
import org.json.JSONArray
import org.json.JSONObject

/** Connects the Flutter interface to [TunnelService] in the other process. */
class TunnelHostApi(private val activity: Activity, private val messenger: BinaryMessenger) :
    TunnelHost, AndroidPower {
    private val main = Handler(Looper.getMainLooper())

    // A measurement blocks its thread for minutes while other calls go on.
    private val background = Executors.newCachedThreadPool()
    private val events = TunnelEvents(messenger)

    private var service: ITunnelService? = null
    private val waiting = mutableListOf<(ITunnelService) -> Unit>()
    private var permissionResult: ((Boolean) -> Unit)? = null

    private val callback =
        object : ITunnelCallback.Stub() {
            override fun onStatus(json: String) {
                main.post { events.onStatus(parseStatus(json)) {} }
            }
        }

    private val connection =
        object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                val connected = ITunnelService.Stub.asInterface(binder)
                service = connected
                runCatching { connected.register(callback) }
                waiting.forEach { it(connected) }
                waiting.clear()
                // The process may have been restarted, so the shown state may be old.
                call({ it.status() }) { result -> result.onSuccess { events.onStatus(parseStatus(it)) {} } }
            }

            override fun onServiceDisconnected(name: ComponentName) {
                service = null
            }
        }

    fun attach() {
        TunnelHost.setUp(messenger, this)
        AndroidPower.setUp(messenger, this)
        val intent = Intent(activity, TunnelService::class.java).setAction(TunnelService.ACTION_BIND)
        activity.bindService(intent, connection, Context.BIND_AUTO_CREATE)
    }

    fun detach() {
        TunnelHost.setUp(messenger, null)
        AndroidPower.setUp(messenger, null)
        service?.let { runCatching { it.unregister(callback) } }
        activity.unbindService(connection)
        background.shutdown()
    }

    /** Runs [request] on the service in the background and reports on the main thread. */
    private fun <T> call(request: (ITunnelService) -> T, reply: (Result<T>) -> Unit) {
        val run = { service: ITunnelService ->
            background.execute {
                val result =
                    runCatching { request(service) }
                        .recoverCatching { throw it as? FlutterError ?: FlutterError("internal", it.toString()) }
                main.post { reply(result) }
            }
        }
        service?.let(run) ?: waiting.add(run)
    }

    private fun parseStatus(json: String): TunnelStatus {
        val status = JSONObject(json)
        val state =
            when (status.getString("state")) {
                "signedOut" -> TunnelState.SIGNED_OUT
                "connecting" -> TunnelState.CONNECTING
                "connected" -> TunnelState.CONNECTED
                "waitingNetwork" -> TunnelState.WAITING_NETWORK
                "failed" -> TunnelState.FAILED
                else -> TunnelState.DISCONNECTED
            }
        fun text(key: String) = if (status.isNull(key)) null else status.getString(key)
        return TunnelStatus(
            state = state,
            errorCode = text("errorCode"),
            username = text("username"),
            connectedAtMs = status.optLong("connectedAtMs"),
            rxBytes = status.optLong("rxBytes"),
            txBytes = status.optLong("txBytes"),
        )
    }

    private fun parseServers(json: String): ServerList {
        val list = JSONObject(json)
        val servers = list.getJSONArray("servers")
        fun JSONObject.text(key: String) = if (isNull(key)) null else getString(key)
        return ServerList(
            List(servers.length()) { index ->
                val server = servers.getJSONObject(index)
                SavedServer(
                    server.getString("id"),
                    server.text("name"),
                    server.getString("address"),
                    server.text("username"),
                )
            },
            list.text("selected"),
        )
    }

    private fun failure(error: JSONObject): FlutterError {
        val code = error.getString("code")
        val details =
            when (code) {
                "device_limit" -> error.getJSONArray("devices").toString()
                "too_many_attempts" -> error.optLong("retryAfter").toString()
                else -> null
            }
        return FlutterError(code, null, details)
    }

    override fun login(
        username: String,
        password: String,
        deviceName: String,
        replaceDevice: String?,
        callback: (Result<Unit>) -> Unit,
    ) =
        call(
            { service ->
                service.login(username, password, deviceName, replaceDevice)?.let { throw failure(JSONObject(it)) }
                Unit
            },
            callback,
        )

    override fun logout(callback: (Result<Unit>) -> Unit) = call({ it.logout() }, callback)

    override fun start(callback: (Result<Unit>) -> Unit) {
        val consent = VpnService.prepare(activity)
        val proceed = { granted: Boolean ->
            if (granted) {
                askForNotifications()
                TunnelService.start(activity)
                callback(Result.success(Unit))
            } else {
                callback(Result.failure(FlutterError("permission_denied")))
            }
        }
        if (consent == null) return proceed(true)
        permissionResult = proceed
        @Suppress("DEPRECATION") // FlutterActivity offers no newer way.
        activity.startActivityForResult(consent, REQUEST_VPN)
    }

    fun onActivityResult(requestCode: Int, resultCode: Int) {
        if (requestCode != REQUEST_VPN) return
        permissionResult?.invoke(resultCode == Activity.RESULT_OK)
        permissionResult = null
    }

    /** The tunnel works without it; the system then only hides the notification. */
    private fun askForNotifications() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            activity.requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
        }
    }

    override fun stop(callback: (Result<Unit>) -> Unit) {
        TunnelService.stop(activity)
        callback(Result.success(Unit))
    }

    override fun status(callback: (Result<TunnelStatus>) -> Unit) = call({ parseStatus(it.status()) }, callback)

    override fun servers(callback: (Result<ServerList>) -> Unit) = call({ parseServers(it.servers()) }, callback)

    override fun addServer(uri: String, callback: (Result<String>) -> Unit) =
        call({ it.addServer(uri) ?: throw FlutterError("bad_bootstrap") }, callback)

    override fun renameServer(id: String, name: String?, callback: (Result<Unit>) -> Unit) =
        call({ it.renameServer(id, name) }, callback)

    override fun selectServer(id: String, callback: (Result<Unit>) -> Unit) = call({ it.selectServer(id) }, callback)

    override fun removeServer(id: String, callback: (Result<Unit>) -> Unit) = call({ it.removeServer(id) }, callback)

    override fun runProbe(maxSeconds: Long, callback: (Result<List<ProbeResult>>) -> Unit) =
        call(
            { service ->
                val json = service.probe(maxSeconds.toInt())
                if (json.startsWith("{")) throw failure(JSONObject(json).getJSONObject("error"))
                val results = JSONArray(json)
                List(results.length()) { index ->
                    val result = results.getJSONObject(index)
                    ProbeResult(result.getLong("idleSeconds"), result.getBoolean("alive"))
                }
            },
            callback,
        )

    override fun exportLogs(callback: (Result<String>) -> Unit) = call({ it.logs() }, callback)

    override fun settings(callback: (Result<TunnelSettings>) -> Unit) =
        call({ TunnelSettings(it.startOnBoot(), it.powerSaving()) }, callback)

    override fun updateSettings(settings: TunnelSettings, callback: (Result<Unit>) -> Unit) =
        call({ it.updateSettings(settings.startOnBoot, settings.powerSaving) }, callback)

    override fun deviceName(callback: (Result<String>) -> Unit) {
        val name = Settings.Global.getString(activity.contentResolver, Settings.Global.DEVICE_NAME)
        callback(Result.success(name ?: Build.MODEL))
    }

    override fun isExempt(): Boolean =
        activity.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(activity.packageName)

    // Allowed here: the app is distributed internally, and a suspended tunnel cuts off the device.
    @Suppress("BatteryLife")
    override fun requestExemption() {
        val uri = Uri.fromParts("package", activity.packageName, null)
        activity.startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, uri))
    }

    private companion object {
        const val REQUEST_VPN = 1001
        const val REQUEST_NOTIFICATIONS = 1002
    }
}
