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
            contentOverride: String? = null, onLine: (String) -> Unit = {}
        ): Result<Unit> {
            stop()
            if (!isAvailable(context)) return Result.failure(RuntimeException("Clash core is not in this build for this CPU"))
            val o = ClashConfig.options(node)
            val content = contentOverride ?: try { resolveContent(node).first } catch (e: Exception) { return Result.failure(e) }
            if (content.isBlank()) return Result.failure(RuntimeException("No proxies in this profile"))
            val dir = workDir(context, name)
            val provider = File(dir, "proxies.yaml")
            provider.writeText(ClashConfig.providerContent(content, node.remark))
            controllerPort = freePort()
            secret = UUID.randomUUID().toString()
            val up = upstream?.let { ClashConfig.Upstream(it.host, it.port, it.username, it.password) }
            val dns = systemDns(context)
            val cfg = if (inspect) ClashConfig.buildInspect(o, provider.absolutePath, listenPort, controllerPort, secret, up, dns)
            else ClashConfig.buildRuntime(o, provider.absolutePath, listenHost, listenPort, controllerPort, secret, up, dns)
            val cfgFile = File(dir, "config.yaml")
            cfgFile.writeText(cfg)
            val pb = ProcessBuilder(binaryPath(context), "-d", dir.absolutePath, "-f", cfgFile.absolutePath)
                .directory(dir).redirectErrorStream(true)
            pb.environment()["HOME"] = dir.absolutePath
            pb.environment()["SAFE_PATHS"] = dir.absolutePath
            val proc = try { pb.start() } catch (e: Exception) { return Result.failure(e) }
            process = proc
            Thread({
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
            val err = lastError ?: log.lastOrNull { it.isNotBlank() } ?: "core did not start"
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
    fun testAll(
        context: Context, node: V2rayNode, contentOverride: String? = null,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
        onResult: (ProxyResult) -> Unit = {}
    ): Result<List<ProxyResult>> {
        val inst = Instance("test")
        val lp = freePort()
        val r = inst.start(context, node, "127.0.0.1", lp, null, inspect = true, contentOverride = contentOverride)
        if (r.isFailure) return Result.failure(r.exceptionOrNull()!!)
        try {
            val prov = inst.api("/providers/proxies/sub") ?: return Result.failure(RuntimeException("Cannot read proxies"))
            val arr = prov.optJSONArray("proxies") ?: return Result.success(emptyList())
            val list = (0 until arr.length()).map { arr.getJSONObject(it) }.map { it.optString("name") to it.optString("type") }
            val o = ClashConfig.options(node)
            val out = CopyOnWriteArrayList<ProxyResult>()
            val pool = Executors.newFixedThreadPool(16)
            var done = 0
            for ((name, type) in list) pool.execute {
                val q = "/proxies/" + URLEncoder.encode(name, "UTF-8").replace("+", "%20") +
                    "/delay?timeout=6000&url=" + URLEncoder.encode(o.testUrl, "UTF-8")
                val d = inst.api(q, timeoutMs = 8000)?.optInt("delay", -1)?.takeIf { it > 0 }
                val res = ProxyResult(name, type, d)
                out.add(res); onResult(res)
                synchronized(this) { done++; onProgress(done, list.size) }
            }
            pool.shutdown(); pool.awaitTermination(5, TimeUnit.MINUTES)
            return Result.success(out.sortedWith(compareBy({ it.delayMs == null }, { it.delayMs ?: Int.MAX_VALUE })))
        } finally { inst.stop() }
    }
}
