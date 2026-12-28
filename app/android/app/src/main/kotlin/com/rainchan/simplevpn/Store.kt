package com.rainchan.simplevpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import android.util.Log
import java.io.File
import java.io.FileNotFoundException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

/** [name] is null until the user chooses one. [bootstrap] is the core's JSON form. */
data class Server(val id: String, val name: String?, val bootstrap: String) {
    val address: String
        get() = endpoint.getString("address")

    /** Only an HTTP header, which need not lead to the server. */
    val host: String
        get() = endpoint.getString("host")

    private val endpoint
        get() = JSONObject(bootstrap).getJSONArray("endpoints").getJSONObject(0)
}

/** [selected] is the ID of the server that the tunnel uses, and null only while there is none. */
data class Servers(val selected: String?, val all: List<Server>) {
    fun find(id: String): Server = requireNotNull(all.find { it.id == id }) { "unknown server" }
}

/** Files of the tunnel process. The directory never takes part in backups. */
class Store(context: Context) {
    private val directory = context.noBackupFilesDir
    private val serversFile = AtomicFile(File(directory, "servers.json"))
    private val settings = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    val servers: Servers
        @Synchronized
        get() {
            val saved = JSONObject(String(read(serversFile) ?: return adoptSingleServer()))
            val all = saved.getJSONArray("servers")
            // The first version of the file named every server after its host.
            val hasDefaultNames = !saved.has("version")
            return Servers(
                if (saved.isNull("selected")) null else saved.getString("selected"),
                List(all.length()) { index ->
                    val server = all.getJSONObject(index)
                    val name = if (server.isNull("name")) null else server.getString("name")
                    Server(server.getString("id"), name, server.getString("bootstrap")).let {
                        if (hasDefaultNames && it.name == it.host) it.copy(name = null) else it
                    }
                },
            )
        }

    /** Returns the ID of the new server, or of the old one with the same [bootstrap]. */
    @Synchronized
    fun addServer(bootstrap: String): String {
        val servers = servers
        servers.all.find { it.bootstrap == bootstrap }?.let { return it.id }
        val server = Server(UUID.randomUUID().toString(), null, bootstrap)
        save(Servers(servers.selected ?: server.id, servers.all + server))
        return server.id
    }

    @Synchronized
    fun renameServer(id: String, name: String?) {
        val servers = servers
        val server = servers.find(id)
        save(servers.copy(all = servers.all.map { if (it == server) it.copy(name = name) else it }))
    }

    @Synchronized
    fun selectServer(id: String) {
        val servers = servers
        save(servers.copy(selected = servers.find(id).id))
    }

    /** Also deletes its profile. If it was selected, the first of the others takes its place. */
    @Synchronized
    fun removeServer(id: String) {
        val servers = servers
        val rest = servers.all - servers.find(id)
        deleteProfile(id)
        save(Servers(servers.selected.takeIf { it != id } ?: rest.firstOrNull()?.id, rest))
    }

    private fun save(servers: Servers) {
        val all = JSONArray()
        for ((id, name, bootstrap) in servers.all) {
            all.put(JSONObject().put("id", id).putOpt("name", name).put("bootstrap", bootstrap))
        }
        val file = JSONObject().put("version", 2).putOpt("selected", servers.selected).put("servers", all)
        write(serversFile, file.toString().toByteArray())
    }

    /** Versions that knew only one server kept its profile where the ID "profile" leads. */
    private fun adoptSingleServer(): Servers {
        val file = AtomicFile(File(directory, "bootstrap.json"))
        val bootstrap = String(read(file) ?: return Servers(null, emptyList()))
        val servers = Servers("profile", listOf(Server("profile", null, bootstrap)))
        save(servers)
        file.delete()
        return servers
    }

    /**
     * What a sign-in to the server [id] left behind; null if there is none. Contains the device's
     * private key, so it is encrypted with a key that cannot leave the device.
     */
    @Synchronized
    fun profile(id: String): String? {
        val file = profileFile(id)
        val data = read(file) ?: return null
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key(id), GCMParameterSpec(128, data, 0, IV_LENGTH))
            String(cipher.doFinal(data, IV_LENGTH, data.size - IV_LENGTH))
        } catch (err: GeneralSecurityException) {
            // The key is gone, for example after a restore. Only a new sign-in helps.
            Log.w(TAG, "stored profile is unreadable: ${err.javaClass.simpleName}")
            file.delete()
            null
        }
    }

    @Synchronized
    fun saveProfile(id: String, profile: String) {
        servers.find(id)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key(id))
        check(cipher.iv.size == IV_LENGTH)
        write(profileFile(id), cipher.iv + cipher.doFinal(profile.toByteArray()))
    }

    @Synchronized
    fun deleteProfile(id: String) {
        profileFile(id).delete()
        KeyStore.getInstance(KEYSTORE).apply { load(null) }.deleteEntry(id)
    }

    private fun profileFile(id: String) = AtomicFile(File(directory, "$id.bin"))

    var startOnBoot: Boolean
        get() = settings.getBoolean("start_on_boot", false)
        set(value) = settings.edit().putBoolean("start_on_boot", value).apply()

    /** Whether the tunnel is on. Still true after the system killed the process. */
    var connected: Boolean
        get() = settings.getBoolean("connected", false)
        set(value) = settings.edit().putBoolean("connected", value).apply()

    var powerSaving: Boolean
        get() = settings.getBoolean("power_saving", true)
        set(value) = settings.edit().putBoolean("power_saving", value).apply()

    private fun read(file: AtomicFile): ByteArray? =
        try {
            file.readFully()
        } catch (_: FileNotFoundException) {
            null
        }

    private fun write(file: AtomicFile, data: ByteArray) {
        val stream = file.startWrite()
        try {
            stream.write(data)
            file.finishWrite(stream)
        } catch (err: Exception) {
            file.failWrite(stream)
            throw err
        }
    }

    /** The key of the server [id], whose name in the key store is the ID. */
    private fun key(id: String): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (keyStore.getKey(id, null) as SecretKey?)?.let { return it }
        val purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        val spec =
            KeyGenParameterSpec.Builder(id, purposes)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).run {
            init(spec)
            generateKey()
        }
    }

    private companion object {
        const val TAG = "SimpleVPN"
        const val KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_LENGTH = 12
    }
}
