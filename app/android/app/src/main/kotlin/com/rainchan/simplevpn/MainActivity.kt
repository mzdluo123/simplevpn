package com.rainchan.simplevpn

import android.content.Intent
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine

class MainActivity : FlutterActivity() {
    private var host: TunnelHostApi? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        host = TunnelHostApi(this, flutterEngine.dartExecutor.binaryMessenger).apply { attach() }
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        host?.detach()
        host = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    @Deprecated("FlutterActivity offers no newer way.")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        host?.onActivityResult(requestCode, resultCode)
    }
}
