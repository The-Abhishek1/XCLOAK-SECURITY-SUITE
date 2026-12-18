package com.xcloak.agent

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.util.Base64
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.security.KeyStore

class MainActivity : FlutterActivity() {
    private var pendingEnrollUri: String? = null
    private var deepLinkChannel: MethodChannel? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        createNotificationChannel()
        captureEnrollUri(intent)
        super.onCreate(savedInstanceState)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        captureEnrollUri(intent)
        pendingEnrollUri?.let { uri ->
            deepLinkChannel?.invokeMethod("onEnrollUri", uri)
        }
    }

    private fun captureEnrollUri(intent: Intent?) {
        val data = intent?.data ?: return
        if (data.scheme == "xcloak" && data.host == "enroll") {
            pendingEnrollUri = data.toString()
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "com.xcloak.agent/tls")
            .setMethodCallHandler { call, result ->
                if (call.method == "getUserCaCertificates") {
                    try {
                        result.success(loadUserCaCertificatesPem())
                    } catch (e: Exception) {
                        result.success("")
                    }
                } else {
                    result.notImplemented()
                }
            }

        deepLinkChannel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "com.xcloak.agent/deep_link")
        deepLinkChannel?.setMethodCallHandler { call, result ->
            if (call.method == "getInitialEnrollUri") {
                val uri = pendingEnrollUri
                pendingEnrollUri = null
                result.success(uri)
            } else {
                result.notImplemented()
            }
        }
    }

    private fun loadUserCaCertificatesPem(): String {
        val ks = KeyStore.getInstance("AndroidCAStore")
        ks.load(null, null)
        val sb = StringBuilder()
        val aliases = ks.aliases()
        while (aliases.hasMoreElements()) {
            val alias = aliases.nextElement()
            if (alias.startsWith("user:")) {
                val cert = ks.getCertificate(alias) ?: continue
                val b64 = Base64.encodeToString(cert.encoded, Base64.NO_WRAP)
                sb.append("-----BEGIN CERTIFICATE-----\n")
                var i = 0
                while (i < b64.length) {
                    val end = minOf(i + 64, b64.length)
                    sb.append(b64.substring(i, end)).append('\n')
                    i = end
                }
                sb.append("-----END CERTIFICATE-----\n")
            }
        }
        return sb.toString()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                "xcloak_agent",
                "XCloak Agent",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "XCloak security agent background service"
                setShowBadge(false)
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(channel)
        }
    }
}
