package com.example.service

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.example.OtpForegroundService
import com.example.data.FastNumberChecker
import com.example.data.NumberAllocResult
import com.example.data.NumberProbeOutcome
import com.example.data.OtpManager
import com.example.data.RcApiClient
import com.example.data.Z
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine

sealed class ExternalNumberOutcome {
    data class Success(val number: String, val isCheckedFresh: Boolean) : ExternalNumberOutcome()
    data class Failure(val message: String) : ExternalNumberOutcome()
}

object ExternalNumberAllocator {

    private const val PREF_NAME = "FBToolSecretStore"
    private const val PREF_RC_API_KEY = "rc_api_key"
    private const val PREF_PERSISTENT_RANGE = "persistent_range_input"
    private const val PREF_SELECTED_RANGE = "selected_range_rid"
    private const val PREF_CHECK_VERIFICATION = "is_number_verification_enabled_v1"
    private const val PREF_LAST_ALLOCATED_NUMBER = "last_allocated_number_v1"

    fun isCheckEnabled(context: Context): Boolean {
        val sp = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return sp.getBoolean(PREF_CHECK_VERIFICATION, true)
    }

    fun getTargetRange(context: Context): String {
        val sp = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val raw = (sp.getString(PREF_PERSISTENT_RANGE, "") ?: "").trim()
            .ifEmpty { (sp.getString(PREF_SELECTED_RANGE, "") ?: "").trim() }
        return raw.replace(Regex("X+$"), "").trim()
    }

    fun getApiKey(context: Context): String {
        val sp = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return (sp.getString(PREF_RC_API_KEY, Z.DEFAULT_RC_API_KEY) ?: Z.DEFAULT_RC_API_KEY).trim()
    }

    /**
     * Allocates (and optionally 2x/Fast-checks) a phone number using the active Range & Check setting.
     * Prefers MainViewModel handler when MainActivity is alive so in-app UI & 3x WebView check stay synced;
     * falls back to direct headless allocation + FastNumberChecker when MainActivity is not alive.
     */
    suspend fun requestNumber(context: Context): ExternalNumberOutcome {
        val appCtx = context.applicationContext
        val apiKey = getApiKey(appCtx)
        if (apiKey.isEmpty()) {
            return ExternalNumberOutcome.Failure("⚠️ অনুগ্রহ করে Menu থেকে RC API Key সেট করুন!")
        }
        val targetRid = getTargetRange(appCtx)
        if (targetRid.isEmpty()) {
            return ExternalNumberOutcome.Failure("❌ অনুগ্রহ করে রেঞ্জ কোড লিখুন!")
        }
        val checkEnabled = isCheckEnabled(appCtx)

        if (OtpForegroundService.hasBubbleNumberHandler()) {
            val vmNumber = suspendCancellableCoroutine<String?> { cont ->
                val dispatched = OtpForegroundService.requestNumberViaHandler { result ->
                    if (cont.isActive) cont.resume(result)
                }
                if (!dispatched && cont.isActive) {
                    cont.resume(null)
                }
            }
            return if (!vmNumber.isNullOrBlank()) {
                ExternalNumberOutcome.Success(vmNumber, checkEnabled)
            } else {
                ExternalNumberOutcome.Failure("⚠️ নাম্বার পাওয়া যায়নি")
            }
        }

        val sp = appCtx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val baseUrl = Z.RC_BASE_URL.trim().trimEnd('/')

        if (!checkEnabled) {
            return when (val res = RcApiClient.allocateNumber(baseUrl, apiKey, targetRid)) {
                is NumberAllocResult.Success -> {
                    saveAndPollNumber(appCtx, sp, res.number, targetRid, baseUrl, apiKey)
                    ExternalNumberOutcome.Success(res.number, isCheckedFresh = false)
                }
                is NumberAllocResult.OutOfStock -> ExternalNumberOutcome.Failure("⚠️ ${res.message}")
                is NumberAllocResult.Error -> ExternalNumberOutcome.Failure("⚠️ ${res.message}")
            }
        }

        val won = AtomicBoolean(false)
        var winnerNumber: String? = null
        var lastError: String? = null
        coroutineScope {
            for (round in 0 until 6) {
                if (won.get()) break
                val probes = (0 until 3).map {
                    async(Dispatchers.IO) {
                        if (won.get()) return@async null
                        when (val alloc = RcApiClient.allocateNumber(baseUrl, apiKey, targetRid)) {
                            is NumberAllocResult.Success -> {
                                val outcome = FastNumberChecker.probeNumber(alloc.number)
                                if (outcome == NumberProbeOutcome.FRESH && won.compareAndSet(false, true)) {
                                    alloc.number
                                } else {
                                    null
                                }
                            }
                            is NumberAllocResult.OutOfStock -> {
                                lastError = alloc.message
                                null
                            }
                            is NumberAllocResult.Error -> {
                                lastError = alloc.message
                                null
                            }
                        }
                    }
                }.awaitAll()
                winnerNumber = probes.firstOrNull { !it.isNullOrBlank() }
                if (!winnerNumber.isNullOrBlank()) break
            }
        }

        val found = winnerNumber
        return if (!found.isNullOrBlank()) {
            saveAndPollNumber(appCtx, sp, found, targetRid, baseUrl, apiKey)
            ExternalNumberOutcome.Success(found, isCheckedFresh = true)
        } else {
            ExternalNumberOutcome.Failure("⚠️ ${lastError ?: "Fresh number পাওয়া যায়নি, আবার চেষ্টা করুন"}")
        }
    }

    private fun saveAndPollNumber(
        context: Context,
        sp: android.content.SharedPreferences,
        phoneNumber: String,
        rid: String,
        baseUrl: String,
        apiKey: String
    ) {
        sp.edit().putString(PREF_LAST_ALLOCATED_NUMBER, phoneNumber).apply()
        OtpManager.addNumber(context, phoneNumber, rid)
        BackgroundPollingEngine.startOtpPolling(context, baseUrl, apiKey, phoneNumber)
    }
}

data class AppPermissionSnapshot(
    val overlayGranted: Boolean,
    val accessibilityGranted: Boolean,
    val notificationsGranted: Boolean,
    val batteryUnrestricted: Boolean,
    val vpnGranted: Boolean
) {
    val grantedCount: Int
        get() = listOf(
            overlayGranted,
            accessibilityGranted,
            notificationsGranted,
            batteryUnrestricted,
            vpnGranted
        ).count { it }

    val totalCount: Int = 5
    val allGranted: Boolean get() = grantedCount == totalCount
}

object PermissionStatusHelper {

    fun snapshot(context: Context): AppPermissionSnapshot {
        val overlay = Build.VERSION.SDK_INT < Build.VERSION_CODES.M || Settings.canDrawOverlays(context)
        val accessibility = isAccessibilityServiceEnabled(context)
        val notifications = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            NotificationManagerCompat.from(context).areNotificationsEnabled()
        }
        val batteryUnrestricted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
                pm?.isIgnoringBatteryOptimizations(context.packageName) == true
            } catch (_: Throwable) {
                false
            }
        } else {
            true
        }
        val vpn = FbLiteVpnService.isPermissionGranted(context)
        return AppPermissionSnapshot(
            overlayGranted = overlay,
            accessibilityGranted = accessibility,
            notificationsGranted = notifications,
            batteryUnrestricted = batteryUnrestricted,
            vpnGranted = vpn
        )
    }

    fun isAccessibilityServiceEnabled(context: Context): Boolean {
        if (FbLiteAccessibilityService.isServiceConnected.value) return true
        return try {
            val enabledServices = Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
            ) ?: ""
            val fullName = "${context.packageName}/${FbLiteAccessibilityService::class.java.name}"
            val shortName = "${context.packageName}/.service.${FbLiteAccessibilityService::class.java.simpleName}"
            enabledServices.split(':').any { entry ->
                entry.equals(fullName, ignoreCase = true) || entry.equals(shortName, ignoreCase = true)
            }
        } catch (_: Throwable) {
            false
        }
    }
}
