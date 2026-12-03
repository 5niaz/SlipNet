package app.slipnet.data.usage

import android.content.Context
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Upload / download byte pair. */
data class UsagePair(val up: Long = 0, val down: Long = 0) {
    val total: Long get() = up + down
    operator fun plus(o: UsagePair) = UsagePair(up + o.up, down + o.down)
}

/** Snapshot shown in the Data usage screen. */
data class DataUsageSnapshot(
    val today: UsagePair = UsagePair(),
    val month: UsagePair = UsagePair(),
    val allTime: UsagePair = UsagePair(),
    /** Last 7 days, newest first: (yyyy-MM-dd, usage). */
    val days: List<Pair<String, UsagePair>> = emptyList(),
    /** Per profile/chain name, biggest first. */
    val perProfile: List<Pair<String, UsagePair>> = emptyList(),
    val since: Long = 0
)

/**
 * Turns monotonically increasing session counters (which reset to 0 on each
 * new connection) into deltas. Pure, unit-testable.
 */
class CounterDelta {
    private var lastUp = -1L
    private var lastDown = -1L

    fun reset() { lastUp = -1L; lastDown = -1L }

    fun next(up: Long, down: Long): UsagePair {
        val du = when {
            lastUp < 0 -> up
            up >= lastUp -> up - lastUp
            else -> up // counter restarted
        }
        val dd = when {
            lastDown < 0 -> down
            down >= lastDown -> down - lastDown
            else -> down
        }
        lastUp = up; lastDown = down
        return UsagePair(du.coerceAtLeast(0), dd.coerceAtLeast(0))
    }
}

/**
 * Persistent data-usage counters: today, this month, all time, last 31 days
 * and per profile. Writes are batched (flush every ~10 s or on disconnect).
 */
class DataUsageStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("data_usage", Context.MODE_PRIVATE)
    private val lock = Any()
    private var pendingUp = 0L
    private var pendingDown = 0L
    private var pendingProfile: String? = null
    private var lastFlush = 0L

    companion object {
        @Volatile private var instance: DataUsageStore? = null
        fun get(context: Context): DataUsageStore =
            instance ?: synchronized(this) {
                instance ?: DataUsageStore(context).also { instance = it }
            }

        private fun dayKey(t: Long = System.currentTimeMillis()) =
            SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date(t))
        private fun monthKey(t: Long = System.currentTimeMillis()) =
            SimpleDateFormat("yyyy-MM", Locale.US).format(Date(t))
    }

    fun add(delta: UsagePair, profileName: String?) {
        if (delta.total <= 0) return
        synchronized(lock) {
            if (pendingProfile != null && pendingProfile != profileName) flushLocked()
            pendingProfile = profileName
            pendingUp += delta.up
            pendingDown += delta.down
            if (System.currentTimeMillis() - lastFlush > 10_000) flushLocked()
        }
    }

    fun flush() = synchronized(lock) { flushLocked() }

    private fun flushLocked() {
        lastFlush = System.currentTimeMillis()
        if (pendingUp == 0L && pendingDown == 0L) return
        val up = pendingUp; val down = pendingDown
        val profile = pendingProfile
        pendingUp = 0; pendingDown = 0
        val day = dayKey(); val month = monthKey()
        val e = prefs.edit()
        fun bump(k: String, v: Long) { e.putLong(k, prefs.getLong(k, 0) + v) }
        bump("all:up", up); bump("all:down", down)
        bump("day:$day:up", up); bump("day:$day:down", down)
        bump("month:$month:up", up); bump("month:$month:down", down)
        if (!prefs.contains("since")) e.putLong("since", System.currentTimeMillis())
        if (!profile.isNullOrBlank()) {
            val json = JSONObject(prefs.getString("profiles", "{}") ?: "{}")
            val p = json.optJSONObject(profile) ?: JSONObject()
            p.put("up", p.optLong("up") + up)
            p.put("down", p.optLong("down") + down)
            json.put(profile, p)
            e.putString("profiles", json.toString())
        }
        // prune day keys older than 31 days
        val cutoff = dayKey(System.currentTimeMillis() - 31L * 86_400_000L)
        for (k in prefs.all.keys) {
            if (k.startsWith("day:")) {
                val d = k.substring(4, 14)
                if (d < cutoff) e.remove(k)
            }
        }
        e.apply()
    }

    private fun pair(prefix: String) = UsagePair(prefs.getLong("$prefix:up", 0), prefs.getLong("$prefix:down", 0))

    fun snapshot(): DataUsageSnapshot {
        flush()
        val now = System.currentTimeMillis()
        val days = (0 until 7).map { i ->
            val k = dayKey(now - i * 86_400_000L)
            k to pair("day:$k")
        }
        val json = JSONObject(prefs.getString("profiles", "{}") ?: "{}")
        val per = json.keys().asSequence().map { name ->
            val o = json.getJSONObject(name)
            name to UsagePair(o.optLong("up"), o.optLong("down"))
        }.sortedByDescending { it.second.total }.toList()
        return DataUsageSnapshot(
            today = pair("day:${dayKey(now)}"),
            month = pair("month:${monthKey(now)}"),
            allTime = pair("all"),
            days = days,
            perProfile = per,
            since = prefs.getLong("since", 0)
        )
    }

    fun reset() = synchronized(lock) {
        pendingUp = 0; pendingDown = 0
        prefs.edit().clear().apply()
    }
}
