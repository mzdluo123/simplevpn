package com.rainchan.simplevpn

/** The Rust core. Only used in the tunnel process. Strings are JSON; see `tunnel.h`. */
object TunnelCore {
    /** Called on the core's threads. Must not call back into the core. */
    interface Callbacks {
        fun onStatus(json: String)

        fun onProfile(json: String)

        fun protect(fd: Int): Boolean
    }

    const val NETWORK_OTHER = 0
    const val NETWORK_WIFI = 1
    const val NETWORK_CELLULAR = 2

    init {
        System.loadLibrary("tunnel")
    }

    external fun start(config: String, callbacks: Callbacks): Boolean

    external fun stop()

    /** Takes ownership of the descriptor. */
    external fun attachFd(fd: Int): Boolean

    external fun setNetwork(available: Boolean, type: Int)

    external fun setInteractive(on: Boolean)

    external fun status(): String?

    external fun login(
        bootstrap: String,
        username: String,
        password: String,
        device: String,
        callbacks: Callbacks,
    ): String?

    external fun logout(config: String, callbacks: Callbacks): Boolean

    external fun probe(maxSeconds: Int): String?

    external fun parseBootstrap(text: String): String?

    external fun log(): String?
}
