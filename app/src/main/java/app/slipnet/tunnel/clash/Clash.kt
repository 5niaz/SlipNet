package app.slipnet.tunnel.clash

import android.content.Context
import android.net.ConnectivityManager
import android.util.Log
import app.slipnet.tunnel.v2ray.V2rayNode
import app.slipnet.tunnel.v2ray.XrayConfigBuilder
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Runtime for Clash profiles: runs the mihomo core (MetaCubeX/mihomo, GPL-3.0),
 * bundled unmodified as libmihomo.so, with a config from [ClashConfig.buildRuntime].
 */
object Clash {
    private val BAD_PROXY = Regex("proxy provider sub error: proxy (\\d+) error: (.*?)\"?$")
    private const val TAG = "Clash"
    private const val BINARY = "libmihomo.so"
    const val VERSION = "1.19.34"

    fun binaryPath(context: Context) = context.applicationInfo.nativeLibraryDir + "/" + BINARY
    fun isAvailable(context: Context) = File(binaryPath(context)).exists()

    private fun workDir(context: Context, name: String) =
        File(context.filesDir, "clash/$name").apply { mkdirs() }

    private fun freePort(): Int = ServerSocket(0).use { it.localPort }

    /** System DNS servers of the current underlying network (IPs only). */
    fun systemDns(context: Context): List<String> = try {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val nets = cm.allNetworks
        nets.mapNotNull { n ->
            val caps = cm.getNetworkCapabilities(n)
            if (caps != null && caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) null
            else cm.getLinkProperties(n)?.dnsServers
        }.flatten().mapNotNull { it.hostAddress?.substringBefore('%') }
            .filter { !it.startsWith("127.") && it != "::1" }.distinct().take(4)
    } catch (_: Exception) { emptyList() }

    /** Download a subscription (Clash YAML, links or base64). */
    fun download(url: String, userAgent: String, timeoutMs: Int = 20000): String {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = timeoutMs; c.readTimeout = timeoutMs
        c.instanceFollowRedirects = true
        c.setRequestProperty("User-Agent", userAgent.ifBlank { "clash.meta" })
        try {
            if (c.responseCode !in 200..299) throw RuntimeException("HTTP ${c.responseCode}")
            val text = c.inputStream.bufferedReader().readText()
            if (text.isBlank()) throw RuntimeException("empty subscription")
            return text
        } finally { c.disconnect() }
    }

    /**
     * The proxy source for a profile: for subscriptions try a fresh download and
     * fall back to the last copy. Returns (content, refreshed options or null).
     */
    fun resolveContent(node: V2rayNode): Pair<String, ClashConfig.Options?> {
        val o = ClashConfig.options(node)
        if (o.url.isBlank()) return o.content to null
        return try {
            val text = download(o.url, o.userAgent)
            text to o.copy(content = text, updatedAt = System.currentTimeMillis())
        } catch (e: Exception) {
            Log.w(TAG, "Subscription download failed: ${e.message}; using last copy")
            if (o.content.isBlank()) throw RuntimeException("Subscription download failed: ${e.message}")
            o.content to null
        }
    }

    class Instance(private val name: String) {
        @Volatile var process: Process? = null
        val log = CopyOnWriteArrayList<String>()
        @Volatile var controllerPort = 0
        @Volatile var secret = ""
        @Volatile var lastError: String? = null

        fun start(
            context: Context, node: V2rayNode, listenHost: String, listenPort: Int,
            upstream: XrayConfigBuilder.Upstream?, inspect: Boolean = false,
            contentOverride: String? = null, pinned: Map<String, Int> = emptyMap(),
            routing: app.slipnet.domain.model.RoutingOptions? = null, geoDir: File? = null,
            onLine: (String) -> Unit = {}
        ): Result<Unit> {
            stop()
            if (!isAvailable(context)) return Result.failure(RuntimeException("Clash core is not in this build for this CPU"))
            val o = ClashConfig.options(node)
            var content = contentOverride ?: try { resolveContent(node).first } catch (e: Exception) { return Result.failure(e) }
            if (content.isBlank()) return Result.failure(RuntimeException("No proxies in this profile"))
            skipped.clear()
            // mihomo rejects the whole provider when one proxy is invalid
            // ("proxy 3 error: ..."): drop that proxy and start again.
            var last: Result<Unit> = Result.failure(RuntimeException("core did not start"))
            repeat(40) {
                last = startWith(context, node, o, content, listenHost, listenPort, upstream, inspect, pinned, onLine, routing, geoDir)
                if (last.isSuccess) return last
                val m = log.firstNotNullOfOrNull { BAD_PROXY.find(it) } ?: return last
                val idx = m.groupValues[1].toInt()
                val name = ClashConfig.entries(content, node.remark).getOrNull(idx)?.name ?: "#$idx"
                val dropped = ClashConfig.dropProxy(content, idx) ?: return last
                skipped += "$name (${m.groupValues[2].take(60)})"
                Log.w(TAG, "Skipping invalid proxy $idx: ${m.groupValues[2]}")
                content = dropped
            }
            return last
        }

        /**
         * Puts the Xray geo files in mihomo's home as GeoIP.dat / GeoSite.dat
         * (copied only when they changed) and returns their codes, or null when
         * they are not available (geo rules are then skipped, never downloaded).
         */
        private fun linkGeo(dir: File, geoDir: File?): Pair<Set<String>, Set<String>>? {
            if (geoDir == null) return null
            return try {
                for ((src, dst) in listOf("geoip.dat" to "GeoIP.dat", "geosite.dat" to "GeoSite.dat")) {
                    val s = File(geoDir, src); val d = File(dir, dst)
                    if (!s.exists() || s.length() == 0L) return null
                    if (!d.exists() || d.length() != s.length() || d.lastModified() < s.lastModified()) s.copyTo(d, overwrite = true)
                }
                app.slipnet.tunnel.GeoCodeCache.get(File(geoDir, "geoip.dat")) to app.slipnet.tunnel.GeoCodeCache.get(File(geoDir, "geosite.dat"))
            } catch (e: Exception) { Log.w(TAG, "geo files for Clash: ${e.message}"); null }
        }

        /** Proxies left out because mihomo rejected them, with the reason. */
        val skipped = CopyOnWriteArrayList<String>()

        private fun startWith(
            context: Context, node: V2rayNode, o: ClashConfig.Options, content: String, listenHost: String, listenPort: Int,
            upstream: XrayConfigBuilder.Upstream?, inspect: Boolean, pinned: Map<String, Int>, onLine: (String) -> Unit,
            routing: app.slipnet.domain.model.RoutingOptions? = null, geoDir: File? = null
        ): Result<Unit> {
            log.clear(); lastError = null
            val dir = workDir(context, name)
            val provider = File(dir, "proxies.yaml")
            provider.writeText(ClashConfig.yamlSafe(ClashConfig.providerContent(content, node.remark)))
            controllerPort = freePort()
            secret = UUID.randomUUID().toString()
            val up = upstream?.let { ClashConfig.Upstream(it.host, it.port, it.username, it.password) }
            val dns = systemDns(context)
            val cfg = if (inspect) ClashConfig.buildInspect(o, provider.absolutePath, listenPort, controllerPort, secret, up, dns, pinned)
            else ClashConfig.buildRuntime(o, provider.absolutePath, listenHost, listenPort, controllerPort, secret, up, dns,
                routing = routing, geoCodes = linkGeo(dir, geoDir), warn = { Log.w(TAG, it) })
            val cfgFile = File(dir, "config.yaml")
            cfgFile.writeText(ClashConfig.yamlSafe(cfg))
            val pb = ProcessBuilder(binaryPath(context), "-d", dir.absolutePath, "-f", cfgFile.absolutePath)
                .directory(dir).redirectErrorStream(true)
            pb.environment()["HOME"] = dir.absolutePath
            pb.environment()["SAFE_PATHS"] = dir.absolutePath
            val proc = try { pb.start() } catch (e: Exception) { return Result.failure(e) }
            process = proc
            val reader = Thread({
                try {
                    val r = BufferedReader(InputStreamReader(proc.inputStream))
                    while (true) {
                        val line = r.readLine() ?: break
                        log.add(line); if (log.size > 80) log.removeAt(0)
                        if (line.contains("level=error") || line.contains("level=fatal")) {
                            lastError = line.substringAfter("msg=").trim('"').take(300)
                        }
                        onLine(line)
                    }
                } catch (_: Exception) {}
            }, "mihomo-$name").apply { isDaemon = true; start() }

            // Ready when the controller answers and the proxy group exists.
            val deadline = System.currentTimeMillis() + 15000
            while (System.currentTimeMillis() < deadline && proc.isAlive) {
                val g = api("/proxies/PROXY")
                if (g != null) {
                    val all = g.optJSONArray("all")
                    if (all == null || all.length() == 0) {
                        Thread.sleep(300)
                        stop()
                        return Result.failure(RuntimeException(
                            if (o.mode == ClashConfig.MODE_SELECT && o.select.isNotBlank()) "Proxy \"${o.select}\" is not in this config"
                            else "No usable proxies in this config" + (lastError?.let { ": $it" } ?: "")))
                    }
                    // port accepting?
                    repeat(20) {
                        try { Socket().use { it.connect(InetSocketAddress(if (listenHost == "0.0.0.0") "127.0.0.1" else listenHost, listenPort), 300) }; return Result.success(Unit) }
                        catch (_: Exception) { Thread.sleep(100) }
                    }
                    return Result.success(Unit)
                }
                Thread.sleep(150)
            }
            if (!proc.isAlive) try { reader.join(1500) } catch (_: Exception) {}
            val err = if (proc.isAlive) "core started but its controller did not answer" + (lastError?.let { " ($it)" } ?: "")
                else lastError ?: log.lastOrNull { it.isNotBlank() } ?: "core did not start"
            stop()
            return Result.failure(RuntimeException("Clash: $err"))
        }

        fun api(path: String, method: String = "GET", body: String? = null, timeoutMs: Int = 3000): JSONObject? = try {
            val c = URL("http://127.0.0.1:$controllerPort$path").openConnection() as HttpURLConnection
            c.connectTimeout = 1000; c.readTimeout = timeoutMs
            c.requestMethod = method
            c.setRequestProperty("Authorization", "Bearer $secret")
            if (body != null) { c.doOutput = true; c.setRequestProperty("Content-Type", "application/json"); c.outputStream.use { it.write(body.toByteArray()) } }
            try {
                if (c.responseCode !in 200..299) null
                else c.inputStream.bufferedReader().readText().let { if (it.isBlank()) JSONObject() else JSONObject(it) }
            } finally { c.disconnect() }
        } catch (_: Exception) { null }

        /** Proxy currently used by the group, e.g. the fastest for Auto. */
        fun current(): String? = api("/proxies/PROXY")?.optString("now")?.takeIf { it.isNotBlank() }

        fun isAlive() = process?.isAlive == true

        fun stop() {
            process?.let { p ->
                try { p.destroy(); Thread.sleep(300); if (p.isAlive) p.destroyForcibly() } catch (_: Exception) {}
            }
            process = null
        }
    }

    data class ProxyResult(val name: String, val type: String, val delayMs: Int?)

    /**
     * Load a profile's proxies and test each one (real HTTP request through it).
     * [onResult] is called as results arrive. Returns all results, fastest first.
     */
    /** Proxy names and types as mihomo reads them from the source (no testing). */
    fun listProxies(context: Context, node: V2rayNode, contentOverride: String? = null): Result<List<ProxyResult>> {
        val inst = Instance("list")
        val r = inst.start(context, node, "127.0.0.1", freePort(), null, inspect = true, contentOverride = contentOverride)
        if (r.isFailure) return Result.failure(r.exceptionOrNull()!!)
        try {
            val prov = inst.api("/providers/proxies/sub") ?: return Result.failure(RuntimeException("Cannot read proxies"))
            val arr = prov.optJSONArray("proxies") ?: return Result.success(emptyList())
            return Result.success((0 until arr.length()).map { arr.getJSONObject(it) }.map { ProxyResult(it.optString("name"), it.optString("type"), null) })
        } finally { inst.stop() }
    }

    fun testAll(
        context: Context, node: V2rayNode, contentOverride: String? = null,
        timeoutMs: Int = 6000, concurrency: Int = 16, cancel: () -> Boolean = { false },
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
        onResult: (ProxyResult) -> Unit = {},
        instanceName: String = "test",
        onSkipped: (List<String>) -> Unit = {}
    ): Result<List<ProxyResult>> {
        val inst = Instance(instanceName)
        val lp = freePort()
        val r = inst.start(context, node, "127.0.0.1", lp, null, inspect = true, contentOverride = contentOverride)
        onSkipped(inst.skipped.toList())
        if (r.isFailure) return Result.failure(r.exceptionOrNull()!!)
        try {
            val prov = inst.api("/providers/proxies/sub") ?: return Result.failure(RuntimeException("Cannot read proxies"))
            val arr = prov.optJSONArray("proxies") ?: return Result.success(emptyList())
            val list = (0 until arr.length()).map { arr.getJSONObject(it) }.map { it.optString("name") to it.optString("type") }
            val o = ClashConfig.options(node)
            val out = CopyOnWriteArrayList<ProxyResult>()
            val pool = Executors.newFixedThreadPool(concurrency.coerceIn(1, 64))
            var done = 0
            for ((name, type) in list) pool.execute {
                if (cancel()) return@execute
                // Provider proxies are tested through the provider's own healthcheck endpoint
                val q = "/providers/proxies/sub/" + URLEncoder.encode(name, "UTF-8").replace("+", "%20") +
                    "/healthcheck?timeout=$timeoutMs&url=" + URLEncoder.encode(o.testUrl, "UTF-8")
                val d = inst.api(q, timeoutMs = timeoutMs + 2000)?.optInt("delay", -1)?.takeIf { it > 0 }
                val res = ProxyResult(name, type, d)
                out.add(res); onResult(res)
                synchronized(this) { done++; onProgress(done, list.size) }
            }
            pool.shutdown(); pool.awaitTermination(5, TimeUnit.MINUTES)
            return Result.success(out.sortedWith(compareBy({ it.delayMs == null }, { it.delayMs ?: Int.MAX_VALUE })))
        } finally { inst.stop() }
    }

    data class SpeedResult(val name: String, val mbps: Double?, val error: String? = null)

    /**
     * Real download speed through each named proxy (a local listener is pinned
     * to every proxy), one after another.
     */
    fun speedTest(
        context: Context, node: V2rayNode, names: List<String>, contentOverride: String? = null,
        bytes: Int = 3_000_000, timeoutMs: Int = 15000, onResult: (SpeedResult) -> Unit = {}
    ): Result<List<SpeedResult>> {
        if (names.isEmpty()) return Result.success(emptyList())
        val pinned = LinkedHashMap<String, Int>()
        for (n in names) pinned[n] = freePort()
        val inst = Instance("speed")
        val r = inst.start(context, node, "127.0.0.1", freePort(), null, inspect = true, contentOverride = contentOverride, pinned = pinned)
        if (r.isFailure) return Result.failure(r.exceptionOrNull()!!)
        val out = ArrayList<SpeedResult>()
        try {
            for ((name, port) in pinned) {
                val res = try {
                    val proxy = java.net.Proxy(java.net.Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
                    val c = URL("https://speed.cloudflare.com/__down?bytes=$bytes").openConnection(proxy) as HttpURLConnection
                    c.connectTimeout = timeoutMs; c.readTimeout = timeoutMs
                    val t0 = System.nanoTime()
                    var got = 0L
                    val deadline = System.currentTimeMillis() + timeoutMs
                    c.inputStream.use { ins ->
                        val buf = ByteArray(32768)
                        while (System.currentTimeMillis() < deadline) {
                            val k = ins.read(buf); if (k < 0) break; got += k
                        }
                    }
                    c.disconnect()
                    val sec = (System.nanoTime() - t0) / 1e9
                    if (got < 50_000) SpeedResult(name, null, "too little data")
                    else SpeedResult(name, Math.round(got * 8 / sec / 1e5) / 10.0)
                } catch (e: Exception) { SpeedResult(name, null, e.message ?: "failed") }
                out += res; onResult(res)
            }
        } finally { inst.stop() }
        return Result.success(out)
    }

    data class EndpointResult(val host: String, val port: Int, val delayMs: Int)

    /**
     * WireGuard / AmneziaWG endpoint scanner: every candidate is a real
     * WireGuard handshake + HTTP request through the mihomo core (not a ping).
     */
    fun scanWireGuard(
        context: Context, node: V2rayNode, conf: String, candidates: List<Pair<String, Int>>,
        batch: Int = 40, timeoutMs: Int = 5000, cancel: () -> Boolean = { false },
        onProgress: (done: Int, total: Int, ok: Int) -> Unit = { _, _, _ -> },
        onResult: (EndpointResult) -> Unit = {}
    ): Result<List<EndpointResult>> {
        val found = CopyOnWriteArrayList<EndpointResult>()
        var done = 0
        for (chunk in candidates.chunked(batch.coerceIn(5, 100))) {
            if (cancel()) break
            val content = ClashConfig.wgScanContent(conf, chunk)
            // Same WireGuard key on many endpoints at once: the server keeps only the
            // newest session, so test a few at a time.
            val r = testAll(context, node.copy(customJson = ClashConfig.toJson(ClashConfig.options(node).copy(url = ""))),
                contentOverride = content, timeoutMs = timeoutMs, concurrency = 4, cancel = cancel)
            if (r.isFailure) return Result.failure(r.exceptionOrNull()!!)
            for (p in r.getOrThrow()) {
                val d = p.delayMs ?: continue
                val host = p.name.substringBeforeLast(':'); val port = p.name.substringAfterLast(':').toIntOrNull() ?: continue
                val e = EndpointResult(host, port, d)
                found += e; onResult(e)
            }
            done += chunk.size
            onProgress(done, candidates.size, found.size)
        }
        if (found.isEmpty() || cancel()) return Result.success(found.sortedBy { it.delayMs })
        // Second pass: re-check the best ones one by one, keep those that pass again.
        val top = found.sortedBy { it.delayMs }.take(10)
        val again = testAll(context, node.copy(customJson = ClashConfig.toJson(ClashConfig.options(node).copy(url = ""))),
            contentOverride = ClashConfig.wgScanContent(conf, top.map { it.host to it.port }), timeoutMs = timeoutMs, concurrency = 1, cancel = cancel)
        val confirmed = again.getOrNull()?.filter { it.delayMs != null }?.mapNotNull { p ->
            val port = p.name.substringAfterLast(':').toIntOrNull() ?: return@mapNotNull null
            EndpointResult(p.name.substringBeforeLast(':'), port, p.delayMs!!)
        }.orEmpty()
        return Result.success((confirmed.ifEmpty { top }).sortedBy { it.delayMs })
    }
}
