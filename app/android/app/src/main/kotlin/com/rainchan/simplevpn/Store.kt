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
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Files of the tunnel process. The directory never takes part in backups. */
class Store(context: Context) {
    private val directory = context.noBackupFilesDir
    private val profileFile = AtomicFile(File(directory, "profile.bin"))
    private val bootstrapFile = AtomicFile(File(directory, "bootstrap.json"))
    private val settings = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    /** Contains the device's private key, so it is encrypted with a key that cannot leave the device. */
    var profile: String?
        @Synchronized get() {
            val data = read(profileFile) ?: return null
            return try {
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, data, 0, IV_LENGTH))
                String(cipher.doFinal(data, IV_LENGTH, data.size - IV_LENGTH))
            } catch (err: GeneralSecurityException) {
                // The key is gone, for example after a restore. Only a new sign-in helps.
                Log.w(TAG, "stored profile is unreadable: ${err.javaClass.simpleName}")
                profileFile.delete()
                null
            }
        }

        @Synchronized set(value) {
            if (value == null) {
                profileFile.delete()
                KeyStore.getInstance(KEYSTORE).apply { load(null) }.deleteEntry(KEY_ALIAS)
                return
            }
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key())
            check(cipher.iv.size == IV_LENGTH)
            write(profileFile, cipher.iv + cipher.doFinal(value.toByteArray()))
        }

    var bootstrap: String?
        get() = read(bootstrapFile)?.let { String(it) }
        set(value) = write(bootstrapFile, checkNotNull(value).toByteArray())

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

    private fun key(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (keyStore.getKey(KEY_ALIAS, null) as SecretKey?)?.let { return it }
        val purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        val spec =
            KeyGenParameterSpec.Builder(KEY_ALIAS, purposes)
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
        const val KEY_ALIAS = "profile"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_LENGTH = 12
    }
}
