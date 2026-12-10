package app.slipnet.tunnel.govpn

import android.content.Context
import android.util.Log
import app.slipnet.tunnel.v2ray.V2rayNode
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit

/**
 * OpenVPN and L2TP/IPsec through `nilvpn` (libnilvpn.so): a small CLI built in CI
 * on govpn (github.com/bclswl0827/govpn, MIT). It runs the VPN in userspace (no
 * TUN, no root) and serves a local SOCKS5 proxy with CONNECT and UDP ASSOCIATE;
 * hostnames are resolved inside the tunnel.
 */
object GoVpn {
    private const val TAG = "GoVpn"
    private const val BINARY = "libnilvpn.so"

    fun binaryPath(context: Context) = context.applicationInfo.nativeLibraryDir + "/" + BINARY
    fun isAvailable(context: Context) = File(binaryPath(context)).exists()
    private fun dir(context: Context) = File(context.filesDir, "govpn").apply { mkdirs() }

    private fun bootstrapDns(context: Context): String = try {
        (app.slipnet.tunnel.clash.Clash.systemDns(context) + listOf("1.1.1.1", "8.8.8.8"))
            .map { it.trim() }.filter { it.isNotBlank() && !it.startsWith("127.") }.distinct().joinToString(",")
    } catch (_: Exception) { "1.1.1.1,8.8.8.8" }

    /** Arguments shared by run / probe for [node]. */
    private fun nodeArgs(context: Context, node: V2rayNode, tag: String): List<String> {
        val o = GoVpnConfig.options(node)
        val a = mutableListOf<String>()
        if (GoVpnConfig.isOpenVpn(node)) {
            val f = File(dir(context), "ovpn-" + tag.replace(Regex("[^A-Za-z0-9_-]"), "_") + ".ovpn")
            f.writeText(o.ovpn)
            a += listOf("-proto", "openvpn", "-config", f.absolutePath)
        } else {
            a += listOf("-proto", "l2tp", "-server", o.server.trim(), "-psk", o.psk)
        }
        if (o.username.isNotBlank()) { a += "-user"; a += o.username; a += "-pass"; a += o.password }
        if (o.dns.isNotBlank()) { a += "-dns"; a += o.dns }
        a += "-bootstrap-dns"; a += bootstrapDns(context)
        return a
    }

    class Instance(private val name: String) {
        @Volatile var process: Process? = null
        val log = CopyOnWriteArrayList<String>()
        @Volatile var ready = false
        @Volatile var address: String? = null

        fun start(
            context: Context, node: V2rayNode, listenHost: String, listenPort: Int,
            timeoutMs: Long = 45_000, upstream: app.slipnet.tunnel.v2ray.XrayConfigBuilder.Upstream? = null,
            onLine: (String) -> Unit = {}
        ): Result<Unit> {
            stop()
            if (upstream != null && node.protocol == V2rayNode.PROTOCOL_L2TP)
                return Result.failure(RuntimeException("L2TP/IPsec can't run behind another chain layer (IPsec needs direct UDP 500/4500). Put it first, or use OpenVPN."))
            if (!isAvailable(context)) return Result.failure(RuntimeException("OpenVPN/L2TP core is not in this build for this CPU"))
            GoVpnConfig.validate(node)?.let { return Result.failure(IllegalArgumentException(it)) }
            val cmd = mutableListOf(binaryPath(context), "run") + nodeArgs(context, node, name) +
                listOf("-socks", "$listenHost:$listenPort", "-timeout", "${(timeoutMs / 1000).coerceIn(10, 90)}s") +
                (upstream?.let { u ->
                    val auth = if (!u.username.isNullOrBlank()) u.username + ":" + (u.password ?: "") + "@" else ""
                    val h = if (u.host.contains(':')) "[${u.host}]" else u.host
                    listOf("-upstream", "$auth$h:${u.port}")
                } ?: emptyList())
            Log.i(TAG, "[$name] starting ${node.protocol} -> $listenHost:$listenPort")
            val pb = ProcessBuilder(cmd).directory(dir(context)).redirectErrorStream(true)
            pb.environment()["HOME"] = dir(context).absolutePath
            val proc = try { pb.start() } catch (e: Exception) { return Result.failure(e) }
            process = proc
            try { proc.outputStream.close() } catch (_: Exception) {}
            Thread({
                try {
                    val r = BufferedReader(InputStreamReader(proc.inputStream))
                    while (true) {
                        val line = r.readLine() ?: break
                        log.add(line); if (log.size > 60) log.removeAt(0)
                        if (line.startsWith("tunnel address")) address = line.removePrefix("tunnel address").trim()
                        if (line.startsWith("nilvpn ready")) ready = true
                        onLine(line)
                    }
                } catch (_: Exception) {}
            }, "govpn-$name").apply { isDaemon = true; start() }
            val deadline = System.currentTimeMillis() + timeoutMs + 5_000
            while (System.currentTimeMillis() < deadline && proc.isAlive && !ready) Thread.sleep(100)
            if (!ready) {
                val err = log.lastOrNull { it.contains("failed") || it.contains("error", true) }
                    ?: log.lastOrNull { it.isNotBlank() } ?: "core did not start"
                stop()
                return Result.failure(RuntimeException(label(node) + ": " + err.removePrefix("connect failed: ").take(240)))
            }
            repeat(20) {
                try { Socket().use { it.connect(InetSocketAddress(listenHost, listenPort), 300) }; return Result.success(Unit) }
                catch (_: Exception) { Thread.sleep(100) }
            }
            return Result.success(Unit)
        }

        fun isAlive() = process?.isAlive == true

        fun stop() {
            process?.let { p ->
                try { p.destroy(); Thread.sleep(250); if (p.isAlive) p.destroyForcibly() } catch (_: Exception) {}
            }
            process = null; ready = false
        }
    }

    fun label(node: V2rayNode) = if (GoVpnConfig.isOpenVpn(node)) "OpenVPN" else "L2TP"

    /** Result of a real connect + HTTP test. */
    data class Probe(
        val ok: Boolean, val ms: Long, val connectMs: Long, val exitIp: String?, val loc: String?, val error: String?,
        val host: String? = null, val country: String? = null, val name: String? = null, val proto: String? = null,
        val ovpn: String? = null
    )

    private fun parseProbe(line: String): Probe? = try {
        val j = JSONObject(line)
        Probe(
            ok = j.optBoolean("ok"), ms = j.optLong("ms"), connectMs = j.optLong("connect_ms"),
            exitIp = j.optString("exit_ip").ifBlank { null }, loc = j.optString("loc").ifBlank { null },
            error = j.optString("error").ifBlank { null }, host = j.optString("host").ifBlank { null },
            country = j.optString("country").ifBlank { null }, name = j.optString("name").ifBlank { null },
            proto = j.optString("proto").ifBlank { null },
            ovpn = j.optString("config").ifBlank { null }?.let { String(java.util.Base64.getDecoder().decode(it)) }
        )
    } catch (_: Exception) { null }

    /** Connect [node], fetch Cloudflare's trace through it, disconnect. */
    fun probe(context: Context, node: V2rayNode, timeoutSec: Int = 25): Probe {
        if (!isAvailable(context)) return Probe(false, 0, 0, null, null, "OpenVPN/L2TP core is not in this build")
        GoVpnConfig.validate(node)?.let { return Probe(false, 0, 0, null, null, it) }
        return try {
            val cmd = mutableListOf(binaryPath(context), "probe") + nodeArgs(context, node, "probe-" + node.hashCode().toUInt()) +
                listOf("-timeout", "${timeoutSec}s")
            val p = ProcessBuilder(cmd).directory(dir(context)).redirectErrorStream(false).start()
            p.outputStream.close()
            Thread { try { p.errorStream.readBytes() } catch (_: Exception) {} }.apply { isDaemon = true; start() }
            val out = p.inputStream.bufferedReader().readText()
            if (!p.waitFor((timeoutSec + 25).toLong(), TimeUnit.SECONDS)) p.destroyForcibly()
            out.lines().firstNotNullOfOrNull { parseProbe(it.trim()) } ?: Probe(false, 0, 0, null, null, "no answer from core")
        } catch (e: Exception) { Probe(false, 0, 0, null, null, e.message) }
    }

    /**
     * Download the VPN Gate list: direct first, then through the app's own local
     * SOCKS proxy (when another profile is connected, since vpngate.net is often blocked).
     */
    fun downloadList(url: String, socksPort: Int?): String {
        val errors = mutableListOf<String>()
        val proxies = listOf(Proxy.NO_PROXY) + (socksPort?.let { listOf(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", it))) } ?: emptyList())
        for (px in proxies) {
            try {
                val c = URL(url).openConnection(px) as HttpURLConnection
                c.connectTimeout = 15000; c.readTimeout = 30000
                c.setRequestProperty("User-Agent", "Mozilla/5.0")
                try {
                    if (c.responseCode !in 200..299) throw RuntimeException("HTTP ${c.responseCode}")
                    val text = c.inputStream.bufferedReader().readText()
                    if (!text.contains(",")) throw RuntimeException("not a server list")
                    return text
                } finally { c.disconnect() }
            } catch (e: Exception) {
                errors += (if (px == Proxy.NO_PROXY) "direct: " else "via connected profile: ") + (e.message ?: e.javaClass.simpleName)
            }
        }
        throw RuntimeException(errors.joinToString("; "))
    }

    /**
     * Scan a VPN Gate CSV: for each server (best score first) really connect and
     * fetch a page through it. [onResult] gets every probe as it finishes.
     */
    fun scan(
        context: Context, csv: String, openVpn: Boolean, limit: Int = 30, concurrency: Int = 5,
        countries: String = "", onResult: (Probe) -> Unit, cancel: () -> Boolean = { false }
    ): Result<Int> {
        if (!isAvailable(context)) return Result.failure(RuntimeException("OpenVPN/L2TP core is not in this build"))
        val f = File(dir(context), "vpngate.csv"); f.writeText(csv)
        val cmd = mutableListOf(
            binaryPath(context), "scan", "-proto", if (openVpn) "openvpn" else "l2tp",
            "-csv", f.absolutePath, "-n", limit.toString(), "-c", concurrency.toString(),
            "-timeout", "20s", "-bootstrap-dns", bootstrapDns(context)
        )
        if (countries.isNotBlank()) { cmd += "-country"; cmd += countries }
        return try {
            val p = ProcessBuilder(cmd).directory(dir(context)).start()
            p.outputStream.close()
            Thread { try { p.errorStream.readBytes() } catch (_: Exception) {} }.apply { isDaemon = true; start() }
            var n = 0
            val r = p.inputStream.bufferedReader()
            while (true) {
                if (cancel()) { p.destroy(); break }
                val line = r.readLine() ?: break
                parseProbe(line.trim())?.let { n++; onResult(it) }
            }
            p.waitFor(5, TimeUnit.SECONDS)
            Result.success(n)
        } catch (e: Exception) { Result.failure(e) }
    }

    /** A profile for a working scan result. */
    fun nodeFrom(p: Probe, openVpn: Boolean): V2rayNode {
        val cc = p.country ?: p.loc ?: ""
        val name = (if (openVpn) "OpenVPN" else "L2TP") + (if (cc.isNotBlank()) " $cc" else "") + (p.host?.let { " ${it}" } ?: "")
        return if (openVpn) GoVpnConfig.newOpenVpn(p.ovpn ?: "", name, cc, p.name ?: "")
        else GoVpnConfig.newL2tp(p.host ?: "", name, country = cc, source = p.name ?: "")
    }
}
