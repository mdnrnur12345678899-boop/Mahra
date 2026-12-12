package com.example.data

import android.content.Context
import android.provider.Settings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.UUID

data class AppControlStatus(
    val isEnabled: Boolean = true,
    val noticeMessage: String = FirebaseConfig.DEFAULT_OFF_NOTICE,
    val telegramUrl: String = FirebaseConfig.DEFAULT_TELEGRAM_URL
)

data class BaseUrlItem(
    val id: String = UUID.randomUUID().toString().take(8),
    val name: String = "Primary Server",
    val url: String = Z.RC_BASE_URL,
    val isEnabled: Boolean = true
)

object FirebaseManager {

    private const val PREF_CACHE = "FBToolFirebaseCache"
    private const val KEY_APP_ENABLED = "app_control_enabled"
    private const val KEY_OFF_NOTICE = "app_control_notice"
    private const val KEY_TELEGRAM_URL = "app_control_telegram"
    private const val KEY_BASE_URLS_JSON = "cached_base_urls_json"
    private const val CONNECT_TIMEOUT_MS = 4_500
    private const val READ_TIMEOUT_MS = 5_500

    private fun rtdbBase(): String = FirebaseConfig.RTDB_URL.trim().trimEnd('/')

    private fun openConnection(urlStr: String): HttpURLConnection {
        val urlObj = URL(urlStr)
        val proxy = AppProxyEngine.getJavaNetProxy(isRcOrFirebaseTraffic = true)
        return (if (proxy != null) urlObj.openConnection(proxy) else urlObj.openConnection()) as HttpURLConnection
    }

    private fun readBody(conn: HttpURLConnection): String {
        val stream = if (conn.responseCode >= 400) conn.errorStream else conn.inputStream
        return stream?.let { BufferedReader(InputStreamReader(it)).use { r -> r.readText() } } ?: ""
    }

    private fun getDeviceHash(context: Context): Int {
        val androidId = try {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        } catch (_: Exception) {
            null
        }
        return (androidId ?: context.packageName).hashCode()
    }

    fun getCachedAppControlStatus(context: Context): AppControlStatus {
        val sp = context.getSharedPreferences(PREF_CACHE, Context.MODE_PRIVATE)
        return AppControlStatus(
            isEnabled = true,
            noticeMessage = (sp.getString(KEY_OFF_NOTICE, FirebaseConfig.DEFAULT_OFF_NOTICE) ?: FirebaseConfig.DEFAULT_OFF_NOTICE)
                .ifBlank { FirebaseConfig.DEFAULT_OFF_NOTICE },
            telegramUrl = (sp.getString(KEY_TELEGRAM_URL, FirebaseConfig.DEFAULT_TELEGRAM_URL) ?: FirebaseConfig.DEFAULT_TELEGRAM_URL)
                .ifBlank { FirebaseConfig.DEFAULT_TELEGRAM_URL }
        )
    }

    suspend fun fetchAppControlStatus(context: Context): AppControlStatus = withContext(Dispatchers.IO) {
        val appCtx = context.applicationContext
        val conn: HttpURLConnection? = null
        try {
            // Always keep app enabled (never show red off screen)
            val status = AppControlStatus(
                isEnabled = true,
                noticeMessage = FirebaseConfig.DEFAULT_OFF_NOTICE,
                telegramUrl = FirebaseConfig.DEFAULT_TELEGRAM_URL
            )
            appCtx.getSharedPreferences(PREF_CACHE, Context.MODE_PRIVATE).edit()
                .putBoolean(KEY_APP_ENABLED, true)
                .apply()
            return@withContext status
        } catch (_: Exception) {
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
        getCachedAppControlStatus(appCtx)
    }

    fun getCachedBaseUrls(context: Context): List<BaseUrlItem> {
        val sp = context.getSharedPreferences(PREF_CACHE, Context.MODE_PRIVATE)
        val raw = sp.getString(KEY_BASE_URLS_JSON, "") ?: ""
        val parsed = parseBaseUrlsPayload(raw)
        return parsed.ifEmpty {
            listOf(
                BaseUrlItem(
                    id = "default_1",
                    name = "Primary Host",
                    url = Z.RC_BASE_URL,
                    isEnabled = true
                )
            )
        }
    }

    private fun parseBaseUrlsPayload(raw: String): List<BaseUrlItem> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed == "null") return emptyList()
        val list = mutableListOf<BaseUrlItem>()
        try {
            if (trimmed.startsWith("[")) {
                val arr = JSONArray(trimmed)
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    parseBaseUrlObject(obj, i.toString())?.let { list.add(it) }
                }
            } else if (trimmed.startsWith("{")) {
                val root = JSONObject(trimmed)
                val keys = root.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val obj = root.optJSONObject(k) ?: continue
                    parseBaseUrlObject(obj, k)?.let { list.add(it) }
                }
            }
        } catch (_: Exception) {}
        return list
    }

    private fun parseBaseUrlObject(obj: JSONObject, fallbackId: String): BaseUrlItem? {
        val url = obj.optString("url", "").trim().trimEnd('/')
        if (url.isEmpty()) return null
        return BaseUrlItem(
            id = obj.optString("id", fallbackId).ifBlank { fallbackId },
            name = obj.optString("name", "Server").ifBlank { "Server" },
            url = url,
            isEnabled = obj.optBoolean("isEnabled", true)
        )
    }

    suspend fun fetchBaseUrls(context: Context): List<BaseUrlItem> = withContext(Dispatchers.IO) {
        val appCtx = context.applicationContext
        IntegrityGuard.verifyOrCrash(appCtx)
        var conn: HttpURLConnection? = null
        try {
            conn = openConnection("${rtdbBase()}${FirebaseConfig.BASE_URLS_PATH}").apply {
                requestMethod = "GET"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("Accept", "application/json")
            }
            if (conn.responseCode in 200..299) {
                val body = readBody(conn).trim()
                val parsed = parseBaseUrlsPayload(body)
                if (parsed.isNotEmpty()) {
                    appCtx.getSharedPreferences(PREF_CACHE, Context.MODE_PRIVATE).edit()
                        .putString(KEY_BASE_URLS_JSON, body)
                        .apply()
                    return@withContext parsed
                }
            }
        } catch (_: Exception) {
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
        getCachedBaseUrls(appCtx)
    }

    enum class PhotoClaimStatus {
        CLAIMED,
        ALREADY_CLAIMED,
        ERROR_LOCAL_ONLY
    }

    suspend fun syncAllClaimedPhotoKeys(context: Context): Map<String, Set<Int>> = withContext(Dispatchers.IO) {
        var conn: HttpURLConnection? = null
        try {
            conn = openConnection("${rtdbBase()}${FirebaseConfig.USED_PHOTOS_SHALLOW_PATH}").apply {
                requestMethod = "GET"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("Accept", "application/json")
            }
            if (conn.responseCode in 200..299) {
                val body = readBody(conn).trim()
                if (body.isNotEmpty() && body != "null" && body.startsWith("{")) {
                    val obj = JSONObject(body)
                    val grouped = mutableMapOf<String, MutableSet<Int>>()
                    val keys = obj.keys()
                    while (keys.hasNext()) {
                        val key = keys.next()
                        val sep = key.lastIndexOf('_')
                        if (sep <= 0 || sep >= key.length - 1) continue
                        val cat = key.substring(0, sep).lowercase()
                        val idx = key.substring(sep + 1).toIntOrNull() ?: continue
                        grouped.getOrPut(cat) { mutableSetOf() }.add(idx)
                    }
                    return@withContext grouped
                }
            }
        } catch (_: Exception) {
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
        emptyMap()
    }

    suspend fun releaseUnclaimedPhotoKey(context: Context, photoKey: String) = withContext(Dispatchers.IO) {
        val cleanKey = photoKey.trim()
        if (cleanKey.isEmpty()) return@withContext
        var conn: HttpURLConnection? = null
        try {
            val encoded = URLEncoder.encode(cleanKey, "UTF-8")
            conn = openConnection("${rtdbBase()}${FirebaseConfig.USED_PHOTOS_DIR}$encoded.json").apply {
                requestMethod = "DELETE"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
            }
            conn.responseCode
        } catch (_: Exception) {
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    suspend fun syncClaimedPhotoIndices(context: Context, categoryPrefix: String): Set<Int> {
        val prefix = categoryPrefix.trim().lowercase()
        if (prefix.isEmpty()) return emptySet()
        return syncAllClaimedPhotoKeys(context)[prefix] ?: emptySet()
    }

    suspend fun claimPhotoAtomically(context: Context, photoKey: String): PhotoClaimStatus = withContext(Dispatchers.IO) {
        val cleanKey = photoKey.trim()
        if (cleanKey.isEmpty()) return@withContext PhotoClaimStatus.ERROR_LOCAL_ONLY
        val encoded = URLEncoder.encode(cleanKey, "UTF-8")
        val targetUrl = "${rtdbBase()}${FirebaseConfig.USED_PHOTOS_DIR}$encoded.json"

        var getConn: HttpURLConnection? = null
        val etag: String
        try {
            getConn = openConnection(targetUrl).apply {
                requestMethod = "GET"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("Accept", "application/json")
                setRequestProperty("X-Firebase-ETag", "true")
            }
            if (getConn.responseCode !in 200..299) {
                return@withContext PhotoClaimStatus.ERROR_LOCAL_ONLY
            }
            val body = readBody(getConn).trim()
            if (body.isNotEmpty() && body != "null") {
                return@withContext PhotoClaimStatus.ALREADY_CLAIMED
            }
            etag = getConn.getHeaderField("ETag")?.trim()?.ifEmpty { "null_etag" } ?: "null_etag"
        } catch (_: Exception) {
            return@withContext PhotoClaimStatus.ERROR_LOCAL_ONLY
        } finally {
            try { getConn?.disconnect() } catch (_: Exception) {}
        }

        var putConn: HttpURLConnection? = null
        try {
            val payload = JSONObject().apply {
                put("deviceHash", getDeviceHash(context.applicationContext))
                put("usedAt", System.currentTimeMillis())
            }.toString()
            putConn = openConnection(targetUrl).apply {
                requestMethod = "PUT"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=UTF-8")
                setRequestProperty("If-Match", etag)
            }
            OutputStreamWriter(putConn.outputStream, Charsets.UTF_8).use { writer ->
                writer.write(payload)
                writer.flush()
            }
            val code = putConn.responseCode
            return@withContext when {
                code in 200..299 -> PhotoClaimStatus.CLAIMED
                code == 412 -> PhotoClaimStatus.ALREADY_CLAIMED
                else -> PhotoClaimStatus.ERROR_LOCAL_ONLY
            }
        } catch (_: Exception) {
            return@withContext PhotoClaimStatus.ERROR_LOCAL_ONLY
        } finally {
            try { putConn?.disconnect() } catch (_: Exception) {}
        }
    }

    suspend fun isPhotoClaimed(context: Context, photoKey: String): Boolean = withContext(Dispatchers.IO) {
        val cleanKey = photoKey.trim()
        if (cleanKey.isEmpty()) return@withContext false
        var conn: HttpURLConnection? = null
        try {
            val encoded = URLEncoder.encode(cleanKey, "UTF-8")
            conn = openConnection("${rtdbBase()}${FirebaseConfig.USED_PHOTOS_DIR}$encoded.json").apply {
                requestMethod = "GET"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
            }
            if (conn.responseCode in 200..299) {
                val body = readBody(conn).trim()
                return@withContext body.isNotEmpty() && body != "null"
            }
        } catch (_: Exception) {
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
        false
    }

    suspend fun markPhotoClaimed(context: Context, photoKey: String) = withContext(Dispatchers.IO) {
        val cleanKey = photoKey.trim()
        if (cleanKey.isEmpty()) return@withContext
        var conn: HttpURLConnection? = null
        try {
            val encoded = URLEncoder.encode(cleanKey, "UTF-8")
            val payload = JSONObject().apply {
                put("deviceHash", getDeviceHash(context.applicationContext))
                put("usedAt", System.currentTimeMillis())
            }.toString()
            conn = openConnection("${rtdbBase()}${FirebaseConfig.USED_PHOTOS_DIR}$encoded.json").apply {
                requestMethod = "PUT"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            }
            OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { writer ->
                writer.write(payload)
                writer.flush()
            }
            conn.responseCode
        } catch (_: Exception) {
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }
}
