package com.example.data

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

object NoticeManager {
    private const val PREF_NOTICES = "RC_NOTICES_STORE"
    private const val KEY_LIST = "notices_json_v1"
    private const val KEY_LAST_ID = "notices_last_id_v1"
    private const val KEY_DISMISSED_STARTUP_ID = "notices_dismissed_startup_id_v1"
    private const val KEY_LAST_READ_ID = "notices_last_read_id_v1"

    private val _notices = MutableStateFlow<List<NoticeItem>>(emptyList())
    val notices: StateFlow<List<NoticeItem>> = _notices.asStateFlow()

    private val _lastId = MutableStateFlow(0L)
    val lastId: StateFlow<Long> = _lastId.asStateFlow()

    private val _unreadCount = MutableStateFlow(0)
    val unreadCount: StateFlow<Int> = _unreadCount.asStateFlow()

    private val _dismissedStartupId = MutableStateFlow(0L)
    val dismissedStartupId: StateFlow<Long> = _dismissedStartupId.asStateFlow()

    private val _errorStatus = MutableStateFlow("")
    val errorStatus: StateFlow<String> = _errorStatus.asStateFlow()

    @Volatile
    private var loaded = false

    @Synchronized
    fun ensureLoaded(context: Context) {
        if (loaded) return
        loaded = true
        val sp = context.getSharedPreferences(PREF_NOTICES, Context.MODE_PRIVATE)
        val raw = sp.getString(KEY_LIST, "[]") ?: "[]"
        val storedLastId = sp.getLong(KEY_LAST_ID, 0L)
        val storedDismissedId = sp.getLong(KEY_DISMISSED_STARTUP_ID, 0L)
        val storedReadId = sp.getLong(KEY_LAST_READ_ID, 0L)

        val parsed = mutableListOf<NoticeItem>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val id = obj.optLong("id", 0L)
                if (id <= 0L) continue
                parsed.add(
                    NoticeItem(
                        id = id,
                        timeSec = obj.optLong("time", 0L),
                        type = obj.optString("type", "text"),
                        text = obj.optString("text", "")
                    )
                )
            }
        } catch (_: Exception) {}

        val sorted = parsed.distinctBy { it.id }.sortedByDescending { it.id }.take(100)
        _notices.value = sorted
        _lastId.value = maxOf(storedLastId, sorted.maxOfOrNull { it.id } ?: 0L)
        _dismissedStartupId.value = storedDismissedId
        _unreadCount.value = sorted.count { it.id > storedReadId }
    }

    @Synchronized
    fun getLastId(context: Context): Long {
        ensureLoaded(context)
        return _lastId.value
    }

    @Synchronized
    fun setErrorStatus(error: String) {
        val cleanError = if (error.contains("invalid", ignoreCase = true)) {
            ""
        } else {
            error
        }
        _errorStatus.value = cleanError
    }

    /**
     * Merges fetched notices and returns newly arrived items sorted oldest-to-newest.
     */
    @Synchronized
    fun mergeFetchedNotices(
        context: Context,
        fetched: List<NoticeItem>,
        serverLatestId: Long
    ): Pair<Long, List<NoticeItem>> {
        ensureLoaded(context)
        _errorStatus.value = ""

        val sp = context.getSharedPreferences(PREF_NOTICES, Context.MODE_PRIVATE)
        val prevLastId = _lastId.value
        val lastReadId = sp.getLong(KEY_LAST_READ_ID, 0L)

        val existingMap = _notices.value.associateBy { it.id }.toMutableMap()
        val newlyArrived = mutableListOf<NoticeItem>()

        for (item in fetched) {
            if (item.id <= 0L) continue
            val isNew = item.id > prevLastId && !existingMap.containsKey(item.id)
            existingMap[item.id] = item
            if (isNew) {
                newlyArrived.add(item)
            }
        }

        val merged = existingMap.values.sortedByDescending { it.id }.take(100)
        val newLastId = maxOf(prevLastId, serverLatestId, merged.maxOfOrNull { it.id } ?: 0L)

        _notices.value = merged
        _lastId.value = newLastId
        _unreadCount.value = merged.count { it.id > lastReadId }

        val arr = JSONArray()
        merged.forEach { n ->
            arr.put(
                JSONObject()
                    .put("id", n.id)
                    .put("time", n.timeSec)
                    .put("type", n.type)
                    .put("text", n.text)
            )
        }
        sp.edit()
            .putString(KEY_LIST, arr.toString())
            .putLong(KEY_LAST_ID, newLastId)
            .apply()

        return prevLastId to newlyArrived.sortedBy { it.id }
    }

    @Synchronized
    fun markAllRead(context: Context) {
        ensureLoaded(context)
        val maxId = maxOf(_lastId.value, _notices.value.maxOfOrNull { it.id } ?: 0L)
        context.getSharedPreferences(PREF_NOTICES, Context.MODE_PRIVATE)
            .edit()
            .putLong(KEY_LAST_READ_ID, maxId)
            .apply()
        _unreadCount.value = 0
    }

    @Synchronized
    fun dismissStartupPopup(context: Context, noticeId: Long) {
        ensureLoaded(context)
        val next = maxOf(_dismissedStartupId.value, noticeId)
        _dismissedStartupId.value = next
        context.getSharedPreferences(PREF_NOTICES, Context.MODE_PRIVATE)
            .edit()
            .putLong(KEY_DISMISSED_STARTUP_ID, next)
            .apply()
    }

    @Synchronized
    fun getUnseenStartupNotice(context: Context): NoticeItem? {
        ensureLoaded(context)
        val latest = _notices.value.firstOrNull() ?: return null
        return if (latest.id > _dismissedStartupId.value) latest else null
    }
}
