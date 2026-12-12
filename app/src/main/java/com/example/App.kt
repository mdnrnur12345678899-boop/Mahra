package com.example

import android.app.Application
import com.example.data.IntegrityGuard

class App : Application() {

    override fun onCreate() {
        super.onCreate()
        // Enforce strict integrity check on application startup.
        // Any modification to DEX, resources, strings, package name, or signature will instantly crash and exit the app.
        try {
            IntegrityGuard.verifyQuickOrCrash(this)
        } catch (e: Throwable) {
            android.os.Process.killProcess(android.os.Process.myPid())
            Runtime.getRuntime().halt(1)
        }
        try {
            val dataDir = applicationInfo?.dataDir
            if (!dataDir.isNullOrEmpty()) {
                val webViewDir = java.io.File(dataDir, "app_webview")
                if (webViewDir.isDirectory) {
                    listOf("variations_seed", "variations_seed_new", "variations_stamp").forEach { name ->
                        val f = java.io.File(webViewDir, name)
                        if (f.exists()) f.delete()
                    }
                }
            }
        } catch (_: Throwable) {}
        Thread({
            try {
                Thread.sleep(1500L)
                IntegrityGuard.verifyBackgroundArtifactsOrCrash(this@App)
            } catch (_: Throwable) {
                android.os.Process.killProcess(android.os.Process.myPid())
                Runtime.getRuntime().halt(1)
            }
        }, "integrity-boot").apply {
            isDaemon = true
            start()
        }
    }
}
