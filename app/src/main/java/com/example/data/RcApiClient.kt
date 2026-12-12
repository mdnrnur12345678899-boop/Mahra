package com.example.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

data class TerminalRangeItem(
    val rangeRaw: String,
    val rid: String,
    val rate: Double = 0.0,
    val hits: Int = 0,
    val highTraffic: Boolean = false,
    val lastAt: Long = 0L,
    val tag: String = ""
)

data class RangeFetchResult(
    val items: List<TerminalRangeItem> = emptyList(),
    val error: String = ""
)

data class BalanceResult(
    val balance: Double = 0.0,
    val currency: String = "TK",
    val totalOtps: Int = 0,
    val success: Boolean = false
)

sealed class NumberAllocResult {
    data class Success(val number: String) : NumberAllocResult()
    data class OutOfStock(val message: String) : NumberAllocResult()
    data class Error(val message: String) : NumberAllocResult()
}

sealed class OtpPollStep {
    data class Received(val otp: String, val message: String, val timeMs: Long) : OtpPollStep()
    data object Waiting : OtpPollStep()
    data class Expired(val message: String) : OtpPollStep()
    data class FatalError(val message: String) : OtpPollStep()
    data object RetryDelay : OtpPollStep()
}

data class NoticeItem(
    val id: Long,
    val timeSec: Long,
    val type: String,
    val text: String
)

data class NoticesFetchResult(
    val notices: List<NoticeItem> = emptyList(),
    val latestId: Long = 0L,
    val httpCode: Int = 0,
    val error: String = ""
)

object RcApiClient {
    private const val USER_AGENT =
        "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36"

    private fun openApiConnection(urlStr: String): HttpURLConnection {
        val urlObj = URL(urlStr)
        val proxy = AppProxyEngine.getJavaNetProxy(isRcOrFirebaseTraffic = true)
        return (if (proxy != null) urlObj.openConnection(proxy) else urlObj.openConnection()) as HttpURLConnection
    }

    private fun readResponse(conn: HttpURLConnection): String {
        val stream = if (conn.responseCode >= 400) conn.errorStream else conn.inputStream
        return stream?.let { BufferedReader(InputStreamReader(it)).use { r -> r.readText() } } ?: ""
    }

    fun apiFailText(httpCode: Int, body: String): String {
        val msg = try {
            JSONObject(body).optString("message", "")
        } catch (_: Exception) {
            ""
        }
        return when (httpCode) {
            401 -> "Invalid API Key"
            403 -> if (msg.isNotEmpty()) msg else "API disabled / banned"
            404 -> if (msg.isNotEmpty()) msg else "Not found / Expired"
            503 -> "Service busy, retry"
            else -> if (msg.isNotEmpty()) "Error $httpCode: $msg" else "Error $httpCode"
        }
    }

    suspend fun fetchBalance(baseUrl: String, apiKey: String): BalanceResult = withContext(Dispatchers.IO) {
        var conn: HttpURLConnection? = null
        try {
            conn = openApiConnection("${baseUrl.trimEnd('/')}/balance")
            conn.requestMethod = "GET"
            conn.setRequestProperty("mauthapi", apiKey)
            conn.setRequestProperty("Accept", "application/json")
            conn.setRequestProperty("User-Agent", USER_AGENT)
            conn.connectTimeout = 6000
            conn.readTimeout = 6000
            val code = conn.responseCode
            val body = readResponse(conn)
            if (code == 200 && body.trimStart().startsWith("{")) {
                val d = JSONObject(body).optJSONObject("data")
                if (d != null) {
                    return@withContext BalanceResult(
                        balance = d.optDouble("balance", 0.0),
                        currency = d.optString("currency", "TK"),
                        totalOtps = d.optInt("total_otps", 0),
                        success = true
                    )
                }
            }
            BalanceResult(success = false)
        } catch (_: Exception) {
            BalanceResult(success = false)
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    suspend fun fetchRanges(baseUrl: String, apiKey: String, tabIndex: Int): RangeFetchResult = withContext(Dispatchers.IO) {
        val loaded = mutableListOf<TerminalRangeItem>()
        var errorMessage = ""
        val cleanBase = baseUrl.trimEnd('/')
        var conn: HttpURLConnection? = null
        try {
            when (tabIndex) {
                0 -> {
                    conn = openApiConnection("$cleanBase/hot-ranges?service=facebook&limit=50")
                    conn.requestMethod = "GET"
                    conn.setRequestProperty("mauthapi", apiKey)
                    conn.setRequestProperty("Accept", "application/json")
                    conn.setRequestProperty("User-Agent", USER_AGENT)
                    conn.connectTimeout = 8000
                    conn.readTimeout = 10000
                    val code = conn.responseCode
                    val body = readResponse(conn)
                    if (code == 200 && body.trimStart().startsWith("{")) {
                        val arr = JSONObject(body).optJSONObject("data")?.optJSONArray("ranges")
                        if (arr != null) {
                            for (i in 0 until arr.length()) {
                                val obj = arr.optJSONObject(i) ?: continue
                                val raw = obj.optString("range", "").trim()
                                if (raw.isEmpty()) continue
                                val rid = raw.replace(Regex("X+$"), "").trim()
                                val display = if (rid.all { it.isDigit() } && !raw.endsWith("X")) "${rid}XXX" else raw
                                loaded.add(
                                    TerminalRangeItem(
                                        rangeRaw = display,
                                        rid = rid,
                                        rate = obj.optDouble("rate", 0.0),
                                        hits = obj.optInt("hits", 0),
                                        highTraffic = obj.optBoolean("high_traffic", false),
                                        lastAt = obj.optLong("last_at", 0L),
                                        tag = "FB Hot"
                                    )
                                )
                            }
                        }
                    } else {
                        errorMessage = apiFailText(code, body)
                    }
                }
                1 -> {
                    conn = openApiConnection("$cleanBase/liveaccess")
                    conn.requestMethod = "GET"
                    conn.setRequestProperty("mauthapi", apiKey)
                    conn.setRequestProperty("Accept", "application/json")
                    conn.setRequestProperty("User-Agent", USER_AGENT)
                    conn.connectTimeout = 8000
                    conn.readTimeout = 10000
                    val code = conn.responseCode
                    val body = readResponse(conn)
                    if (code == 200 && body.trimStart().startsWith("{")) {
                        val services = JSONObject(body).optJSONObject("data")?.optJSONArray("services")
                        if (services != null) {
                            val seen = HashSet<String>()
                            for (i in 0 until services.length()) {
                                val item = services.optJSONObject(i) ?: continue
                                val sid = item.optString("sid", "")
                                val sName = item.optString("service_name", "")
                                val label = sid.ifEmpty { sName }
                                val lower = label.lowercase()
                                val isFb = lower.contains("fb") || lower.contains("facebook") || lower.contains("fblite")
                                if (!isFb) continue

                                val lastAt = item.optLong("last_at", 0L)
                                val ranges = item.optJSONArray("ranges") ?: continue
                                for (r in 0 until ranges.length()) {
                                    val raw = ranges.optString(r, "").trim()
                                    if (raw.isEmpty()) continue
                                    val rid = raw.replace(Regex("X+$"), "").trim()
                                    if (seen.add(rid)) {
                                        val display = if (rid.all { it.isDigit() } && !raw.endsWith("X")) "${rid}XXX" else raw
                                        loaded.add(
                                            TerminalRangeItem(
                                                rangeRaw = display,
                                                rid = rid,
                                                highTraffic = true,
                                                lastAt = lastAt,
                                                tag = label.ifEmpty { "Facebook" }
                                            )
                                        )
                                    }
                                }
                            }
                        }
                    } else {
                        errorMessage = apiFailText(code, body)
                    }
                }
                else -> {
                    conn = openApiConnection("$cleanBase/ranges?service=facebook")
                    conn.requestMethod = "GET"
                    conn.setRequestProperty("mauthapi", apiKey)
                    conn.setRequestProperty("Accept", "application/json")
                    conn.setRequestProperty("User-Agent", USER_AGENT)
                    conn.connectTimeout = 8000
                    conn.readTimeout = 10000
                    val code = conn.responseCode
                    val body = readResponse(conn)
                    if (code == 200 && body.trimStart().startsWith("{")) {
                        val arr = JSONObject(body).optJSONObject("data")?.optJSONArray("ranges")
                        if (arr != null) {
                            for (i in 0 until arr.length()) {
                                val obj = arr.optJSONObject(i) ?: continue
                                val raw = obj.optString("range", "").trim()
                                if (raw.isEmpty()) continue
                                val rid = raw.replace(Regex("X+$"), "").trim()
                                val display = if (rid.all { it.isDigit() } && !raw.endsWith("X")) "${rid}XXX" else raw
                                loaded.add(
                                    TerminalRangeItem(
                                        rangeRaw = display,
                                        rid = rid,
                                        rate = obj.optDouble("rate", 0.0),
                                        hits = obj.optInt("hits", 0),
                                        highTraffic = obj.optBoolean("high_traffic", false),
                                        tag = "FB Range"
                                    )
                                )
                            }
                        }
                    } else {
                        errorMessage = apiFailText(code, body)
                    }
                }
            }
        } catch (_: Exception) {
            errorMessage = "Network error"
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
        RangeFetchResult(items = loaded, error = errorMessage)
    }

    suspend fun allocateNumber(baseUrl: String, apiKey: String, targetRid: String): NumberAllocResult = withContext(Dispatchers.IO) {
        var conn: HttpURLConnection? = null
        try {
            conn = openApiConnection("${baseUrl.trimEnd('/')}/getnum")
            conn.requestMethod = "POST"
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("mauthapi", apiKey)
            conn.setRequestProperty("Accept", "application/json")
            conn.setRequestProperty("User-Agent", USER_AGENT)
            conn.connectTimeout = 10000
            conn.readTimeout = 15000
            conn.doOutput = true

            conn.outputStream.use { os ->
                os.write(JSONObject().put("rid", targetRid).toString().toByteArray())
                os.flush()
            }

            val httpCode = conn.responseCode
            val bodyText = readResponse(conn)

            if (httpCode >= 400 || !bodyText.trimStart().startsWith("{")) {
                return@withContext NumberAllocResult.Error(apiFailText(httpCode, bodyText))
            }

            val numJson = JSONObject(bodyText)
            val meta = numJson.optJSONObject("meta")
            val metaCode = meta?.optInt("code", 200) ?: 200
            val metaStatus = meta?.optString("status", "") ?: ""
            val msg = numJson.optString("message", "")

            if (metaCode == 200 && (metaStatus == "ok" || metaStatus.isEmpty())) {
                val data = numJson.optJSONObject("data")
                val noPlus = data?.optString("no_plus_number", "")?.trim() ?: ""
                val fullNum = data?.optString("full_number", "")?.trim()?.removePrefix("+") ?: ""
                val finalNumber = noPlus.ifEmpty { fullNum }
                if (finalNumber.isEmpty()) {
                    NumberAllocResult.Error("Empty Number")
                } else {
                    NumberAllocResult.Success(finalNumber)
                }
            } else if (metaCode == 2946 || metaStatus == "not_found") {
                NumberAllocResult.OutOfStock(msg.ifEmpty { "Out of Stock" })
            } else {
                NumberAllocResult.Error(msg.ifEmpty { apiFailText(metaCode, bodyText) })
            }
        } catch (_: Exception) {
            NumberAllocResult.Error("Network Error")
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    fun pollOtpOnce(
        baseUrl: String,
        apiKey: String,
        cleanTarget: String,
        onConnCreated: (HttpURLConnection) -> Unit
    ): OtpPollStep {
        val encodedNum = try { URLEncoder.encode(cleanTarget, "UTF-8") } catch (_: Exception) { cleanTarget }
        val endpoint = "${baseUrl.trimEnd('/')}/otp?number=$encodedNum&wait=25"
        var conn: HttpURLConnection? = null
        return try {
            conn = openApiConnection(endpoint)
            onConnCreated(conn)
            conn.requestMethod = "GET"
            conn.setRequestProperty("mauthapi", apiKey)
            conn.setRequestProperty("Accept", "application/json")
            conn.setRequestProperty("User-Agent", USER_AGENT)
            conn.connectTimeout = 8000
            conn.readTimeout = 35000

            val httpCode = conn.responseCode
            val bodyText = readResponse(conn)

            when {
                httpCode == 401 || httpCode == 403 -> OtpPollStep.FatalError(apiFailText(httpCode, bodyText))
                httpCode == 404 -> OtpPollStep.Expired("Expired / Not Found")
                httpCode == 503 -> OtpPollStep.RetryDelay
                httpCode == 200 && bodyText.trimStart().startsWith("{") -> {
                    val json = JSONObject(bodyText)
                    val meta = json.optJSONObject("meta")
                    val metaCode = meta?.optInt("code", 200) ?: 200
                    val metaStatus = meta?.optString("status", "") ?: ""

                    if (metaStatus == "ok" && json.optJSONObject("data") != null) {
                        val data = json.getJSONObject("data")
                        val apiOtp = data.optString("otp", "").trim()
                        val msg = data.optString("message", "").trim()
                        val timeMs = data.optLong("time", System.currentTimeMillis())
                        val code = apiOtp.ifEmpty { TotpHelper.extractCode(msg) }
                        if (code.isNotEmpty()) {
                            OtpPollStep.Received(code, msg.ifEmpty { "OTP: $code" }, timeMs)
                        } else {
                            OtpPollStep.Waiting
                        }
                    } else if (metaCode == 404 || metaStatus == "not_found") {
                        OtpPollStep.Expired("Expired")
                    } else if (metaStatus == "waiting") {
                        OtpPollStep.Waiting
                    } else {
                        OtpPollStep.RetryDelay
                    }
                }
                else -> OtpPollStep.RetryDelay
            }
        } catch (_: Exception) {
            OtpPollStep.RetryDelay
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    suspend fun fetchDongVanOtp(
        email: String,
        pass: String,
        rToken: String,
        cId: String,
        dongVanApiKey: String
    ): String? = withContext(Dispatchers.IO) {
        var finalRefreshToken = rToken
        var finalClientId = cId
        if ((finalRefreshToken.isEmpty() || finalClientId.isEmpty()) && dongVanApiKey.isNotEmpty()) {
            var conn: HttpURLConnection? = null
            try {
                conn = URL(Z.DONGVAN_OAUTH_URL).openConnection() as HttpURLConnection
                conn.requestMethod = "POST"
                conn.setRequestProperty("Content-Type", "application/json")
                conn.connectTimeout = 8000
                conn.doOutput = true
                val jsonBody = JSONObject()
                    .put("email", email)
                    .put("password", pass)
                    .put("apikey", dongVanApiKey)
                conn.outputStream.use { os ->
                    os.write(jsonBody.toString().toByteArray())
                    os.flush()
                }
                if (conn.responseCode == 200) {
                    val jsonRes = JSONObject(readResponse(conn))
                    if (jsonRes.optBoolean("status", false)) {
                        val tokenParts = jsonRes.optString("oauth2", "").split("|")
                        if (tokenParts.size >= 2) {
                            finalRefreshToken = tokenParts[0].trim()
                            finalClientId = tokenParts[1].trim()
                        }
                    }
                }
            } catch (_: Exception) {
            } finally {
                try { conn?.disconnect() } catch (_: Exception) {}
            }
        }

        if (finalRefreshToken.isNotEmpty()) {
            var codeConn: HttpURLConnection? = null
            try {
                codeConn = URL(Z.DONGVAN_CODE_URL).openConnection() as HttpURLConnection
                codeConn.requestMethod = "POST"
                codeConn.setRequestProperty("Content-Type", "application/json")
                codeConn.connectTimeout = 8000
                codeConn.doOutput = true
                val bodyJson = JSONObject()
                    .put("email", email)
                    .put("refresh_token", finalRefreshToken)
                    .put("client_id", finalClientId)
                    .put("type", "facebook")
                codeConn.outputStream.use { os ->
                    os.write(bodyJson.toString().toByteArray())
                    os.flush()
                }
                if (codeConn.responseCode == 200) {
                    val jsonRes2 = JSONObject(readResponse(codeConn))
                    if (jsonRes2.optBoolean("status", false) && jsonRes2.optString("code", "").isNotEmpty()) {
                        return@withContext jsonRes2.optString("code").trim()
                    }
                }
            } catch (_: Exception) {
            } finally {
                try { codeConn?.disconnect() } catch (_: Exception) {}
            }
        }
        null
    }

    suspend fun fetchNotices(
        baseUrl: String,
        apiKey: String,
        sinceId: Long = 0L,
        limit: Int = 50
    ): NoticesFetchResult = withContext(Dispatchers.IO) {
        if (apiKey.trim().isEmpty()) {
            return@withContext NoticesFetchResult(httpCode = 401, error = "API Key not set")
        }
        val cleanBase = baseUrl.trimEnd('/')
        val clampedLimit = limit.coerceIn(1, 100)
        val endpoint = "$cleanBase/notices?since_id=${sinceId.coerceAtLeast(0L)}&limit=$clampedLimit"
        var conn: HttpURLConnection? = null
        try {
            conn = openApiConnection(endpoint)
            conn.requestMethod = "GET"
            conn.setRequestProperty("mauthapi", apiKey.trim())
            conn.setRequestProperty("Accept", "application/json")
            conn.setRequestProperty("User-Agent", USER_AGENT)
            conn.connectTimeout = 8000
            conn.readTimeout = 10000

            val code = conn.responseCode
            val body = readResponse(conn)
            if (code == 200 && body.trimStart().startsWith("{")) {
                val root = JSONObject(body)
                val dataObj = root.optJSONObject("data") ?: root
                val arr = dataObj.optJSONArray("notices")
                val latestId = dataObj.optLong("latest_id", root.optLong("latest_id", sinceId))
                val items = mutableListOf<NoticeItem>()
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val obj = arr.optJSONObject(i) ?: continue
                        val id = obj.optLong("id", 0L)
                        if (id <= 0L) continue
                        val type = obj.optString("type", "text").trim().ifEmpty { "text" }
                        val text = obj.optString("text", "")
                            .ifEmpty { obj.optString("caption", "") }
                            .ifEmpty { obj.optString("message", "") }
                            .trim()
                        val displayBody = if (text.isNotEmpty()) text else "[${type.uppercase()} notice #$id]"
                        val timeSec = obj.optLong("time", System.currentTimeMillis() / 1000L)
                        items.add(
                            NoticeItem(
                                id = id,
                                timeSec = timeSec,
                                type = type,
                                text = displayBody
                            )
                        )
                    }
                }
                NoticesFetchResult(
                    notices = items,
                    latestId = maxOf(latestId, items.maxOfOrNull { it.id } ?: 0L),
                    httpCode = 200
                )
            } else {
                NoticesFetchResult(
                    httpCode = code,
                    error = apiFailText(code, body)
                )
            }
        } catch (_: Exception) {
            NoticesFetchResult(httpCode = -1, error = "Network error")
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }
}

