package app.slipnet.tunnel.finder

import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Shared helpers for the online config finders (SOCKS5 / DoH).
 * Pure JVM code (no Android APIs) so it can be unit-tested off-device.
 */
object FinderNet {

    /**
     * raw.githubusercontent.com is often filtered; jsDelivr serves the same
     * GitHub file and is usually reachable. Returns the URL first, then mirrors.
     */
    fun withMirrors(url: String): List<String> {
        val m = Regex("^https://raw\\.githubusercontent\\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$").find(url)
            ?: return listOf(url)
        val (owner, repo, branch, path) = m.destructured
        if (owner == "wiki") return listOf(url)
        return listOf(
            url,
            "https://cdn.jsdelivr.net/gh/$owner/$repo@$branch/$path",
            "https://fastly.jsdelivr.net/gh/$owner/$repo@$branch/$path"
        )
    }

    /** Download text, trying each mirror; returns null if all fail. */
    fun fetchText(url: String, timeoutMs: Int = 15_000, maxBytes: Int = 4 * 1024 * 1024): String? {
        for (u in withMirrors(url)) {
            try {
                val c = URL(u).openConnection() as HttpURLConnection
                c.connectTimeout = timeoutMs
                c.readTimeout = timeoutMs
                c.instanceFollowRedirects = true
                c.setRequestProperty("User-Agent", "Mozilla/5.0 NilmahNet-Finder")
                try {
                    if (c.responseCode !in 200..299) continue
                    c.inputStream.use { input ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(16 * 1024)
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            out.write(buf, 0, n)
                            if (out.size() > maxBytes) break
                        }
                        val text = out.toString("UTF-8")
                        if (text.isNotBlank()) return text
                    }
                } finally {
                    c.disconnect()
                }
            } catch (_: Exception) {
                // try next mirror
            }
        }
        return null
    }
}
