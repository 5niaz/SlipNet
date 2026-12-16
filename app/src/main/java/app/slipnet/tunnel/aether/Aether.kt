package app.slipnet.tunnel.aether

import android.content.Context
import android.util.Log
import app.slipnet.tunnel.v2ray.V2rayNode
import app.slipnet.tunnel.v2ray.XrayConfigBuilder
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList

/**
 * The Aether WARP core (github.com/CluvexStudio/Aether, AGPL-3.0), bundled
 * unmodified as libaether.so. It registers its own WARP identity, scans for a
 * reachable Cloudflare edge with end-to-end data validation, and serves a local
 * SOCKS5 proxy. "Aether" is a trademark of CluvexStudio; this app only runs the
 * engine and is not affiliated with it.
 *
 * Options live in [V2rayNode.customJson] as [Options] JSON. [V2rayNode.address] /
 * [V2rayNode.port] are an optional fixed peer (blank = scan on connect).
 */
object Aether {
    val PROTOCOLS get() = AetherConfig.PROTOCOLS
    val SCAN_MODES get() = AetherConfig.SCAN_MODES
    val NOIZE get() = AetherConfig.NOIZE
    val IPS get() = AetherConfig.IPS
    val SNIS get() = AetherConfig.SNIS
    fun options(node: V2rayNode) = AetherConfig.options(node)
    fun withOptions(node: V2rayNode, o: AetherConfig.Options) = AetherConfig.withOptions(node, o)
    fun newNode() = AetherConfig.newNode()
    fun peerOf(node: V2rayNode) = AetherConfig.peerOf(node)
    private fun enc(s: String) = java.net.URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    private const val TAG = "Aether"
    private const val BINARY = "libaether.so"
    const val VERSION = "2.4.0"

    fun binaryPath(context: Context) = context.applicationInfo.nativeLibraryDir + "/" + BINARY
    fun isAvailable(context: Context) = File(binaryPath(context)).exists()
    /** psiphon-tunnel-core console client from the same Aether release, bundled as libpsiphon.so. */
    fun psiphonPath(context: Context) = context.applicationInfo.nativeLibraryDir + "/libpsiphon.so"
    fun psiphonAvailable(context: Context) = File(psiphonPath(context)).exists()

    /** Command line for the engine. No interactive question is left open. */
    fun command(
        context: Context, node: V2rayNode, listenHost: String, listenPort: Int,
        upstream: XrayConfigBuilder.Upstream?, scanMode: String? = null, forceScan: Boolean = false,
        instanceName: String? = null
    ): List<String> {
        val o = options(node)
        val dir = idDir(context)
        if (o.protocol == AetherConfig.PSIPHON) {
            // One data dir per instance: psiphon locks its datastore.
            val pdir = File(dir, "psiphon-" + (instanceName ?: "main").replace(Regex("[^A-Za-z0-9_-]"), "_")).apply { mkdirs() }
            val c = mutableListOf(
                binaryPath(context),
                "--bind", "$listenHost:$listenPort",
                "--config", File(dir, "aether-psiphon.toml").absolutePath,
                "--psiphon-only",
                "--psiphon-bin", psiphonPath(context),
                "--psiphon-dir", pdir.absolutePath,
                "--psiphon-mode", o.psiphonMode.takeIf { it in AetherConfig.PSIPHON_MODES } ?: "auto"
            )
            // Android has no /etc/resolv.conf for the Go resolver: give psiphon the device's DNS + public fallbacks.
            try {
                val dns = (app.slipnet.tunnel.clash.Clash.systemDns(context) + listOf("1.1.1.1", "8.8.8.8", "9.9.9.9"))
                    .map { it.trim() }.filter { it.isNotBlank() && !it.startsWith("127.") }.distinct()
                val extra = File(pdir, "nilmah-extra.json")
                extra.writeText(org.json.JSONObject().put("DNSResolverAlternateServers", org.json.JSONArray(dns)).toString())
                c += "--psiphon-config"; c += extra.absolutePath
            } catch (_: Exception) {}
            if (o.region.isNotBlank()) { c += "--psiphon-region"; c += o.region }
            if (upstream != null) {
                val auth = if (!upstream.username.isNullOrBlank())
                    enc(upstream.username) + ":" + enc(upstream.password ?: "") + "@" else ""
                val h = if (upstream.host.contains(':')) "[${upstream.host}]" else upstream.host
                c += "--upstream"; c += "socks5://$auth$h:${upstream.port}"
            }
            return c
        }
        val cmd = mutableListOf(
            binaryPath(context),
            "--bind", "$listenHost:$listenPort",
            "--config", File(dir, "aether.toml").absolutePath,
            "--masque-config", File(dir, "aether-masque.toml").absolutePath,
            "--protocol", o.protocol.ifBlank { "masque" },
            "--scan", scanMode ?: o.scan.ifBlank { "balanced" },
            "--ip", when (o.ip) { "6" -> "v6"; "dual" -> "both"; else -> "v4" }
        )
        if (o.protocol == "masque" || o.protocol == "mim" || o.protocol == "gool") cmd += if (o.h2) "--h2" else "--h3"
        if (o.noize.isNotBlank()) { cmd += "--noize"; cmd += o.noize }
        if (o.sni.isNotBlank()) { cmd += "--masque-sni"; cmd += o.sni }
        if (o.fragment) cmd += "--fragment"
        if (!o.quicV2) cmd += "--no-quic-v2"
        if (o.exitLoc.isNotBlank()) { cmd += "--exit-loc"; cmd += o.exitLoc }
        if (o.dns.isNotBlank()) { cmd += "--dns"; cmd += o.dns }
        cmd += if (o.quickReconnect && !forceScan) "--quick-reconnect" else "--no-quick-reconnect"
        val peer = if (forceScan) null else peerOf(node)
        if (peer != null) {
            when (o.protocol) {
                "mim" -> { cmd += "--mim-outer"; cmd += peer }
                "wg" -> { cmd += "--peer"; cmd += peer }
                else -> { cmd += "--peer"; cmd += peer }
            }
        }
        if (upstream != null) {
            val auth = if (!upstream.username.isNullOrBlank())
                enc(upstream.username) + ":" + enc(upstream.password ?: "") + "@" else ""
            val h = if (upstream.host.contains(':')) "[${upstream.host}]" else upstream.host
            cmd += "--upstream"; cmd += "socks5://$auth$h:${upstream.port}"
        }
        return cmd
    }

    private fun idDir(context: Context) = File(context.filesDir, "aether").apply { mkdirs() }

    /** A running engine. Readiness = "socks5 server listening" (after its own data check). */
    class Instance(private val name: String) {
        @Volatile var process: Process? = null
        val log = CopyOnWriteArrayList<String>()
        @Volatile var selected: String? = null
        @Volatile var exitInfo: String? = null
        @Volatile var listening = false

        fun start(
            context: Context, node: V2rayNode, listenHost: String, listenPort: Int,
            upstream: XrayConfigBuilder.Upstream?, timeoutMs: Long = 150_000,
            scanMode: String? = null, forceScan: Boolean = false, onLine: (String) -> Unit = {}
        ): Result<Unit> {
            stop()
            if (!isAvailable(context)) return Result.failure(RuntimeException("Aether core is not in this build for this CPU"))
            val psiphon = AetherConfig.options(node).protocol == AetherConfig.PSIPHON
            if (psiphon && !psiphonAvailable(context)) return Result.failure(RuntimeException("Psiphon core is not in this build for this CPU"))
            if (psiphon) {
                // A previous app process may have died leaving this instance's Aether/Psiphon
                // alive (holding the datastore lock and a tunnel): kill them first.
                val pdir = File(idDir(context), "psiphon-" + name.replace(Regex("[^A-Za-z0-9_-]"), "_")).absolutePath
                val stale = app.slipnet.tunnel.ProcTree.pidsWithArgUnder(pdir)
                if (stale.isNotEmpty()) {
                    Log.w(TAG, "[$name] killing stale psiphon/aether processes: $stale")
                    app.slipnet.tunnel.ProcTree.kill(stale)
                }
            }
            val cmd = command(context, node, listenHost, listenPort, upstream, scanMode, forceScan, name)
            Log.i(TAG, "[$name] starting: " + cmd.drop(1).joinToString(" "))
            val pb = ProcessBuilder(cmd).directory(idDir(context)).redirectErrorStream(true)
            pb.environment()["HOME"] = idDir(context).absolutePath
            pb.environment()["AETHER_REPROVISION"] = "1"
            val proc = try { pb.start() } catch (e: Exception) { return Result.failure(e) }
            process = proc
            try { proc.outputStream.close() } catch (_: Exception) {}
            Thread({
                try {
                    val r = BufferedReader(InputStreamReader(proc.inputStream))
                    while (true) {
                        val raw = r.readLine() ?: break
                        val line = raw.replace(Regex("^\\[[^\\]]*\\]\\s*"), "").replace(Regex("\u001B\\[[0-9;]*m"), "")
                        log.add(line); if (log.size > 80) log.removeAt(0)
                        Regex("selected (?:MASQUE gateway|WireGuard endpoint) (\\S+)").find(line)?.let { selected = it.groupValues[1] }
                        Regex("using cloudflare edge (\\S+)").find(line)?.let { if (selected == null) selected = it.groupValues[1] }
                        if (line.contains(" exit: ")) exitInfo = line.substringAfter(" exit: ").trim()
                        if (line.contains("socks5 server listening") || line.contains("psiphon is ready")) listening = true
                        onLine(line)
                    }
                } catch (_: Exception) {}
            }, "aether-$name").apply { isDaemon = true; start() }

            val deadline = System.currentTimeMillis() + if (psiphon) maxOf(timeoutMs, 200_000) else timeoutMs
            while (System.currentTimeMillis() < deadline && proc.isAlive && !listening) Thread.sleep(150)
            if (!listening) {
                val err = log.lastOrNull { it.startsWith("[-]") || it.contains("error", true) }
                    ?: log.lastOrNull { it.isNotBlank() } ?: "engine did not start"
                stop()
                return Result.failure(RuntimeException((if (psiphon) "Psiphon: " else "Aether: ") + err))
            }
            // Port really accepting?
            repeat(20) {
                try { Socket().use { it.connect(InetSocketAddress(listenHost, listenPort), 300) }; return Result.success(Unit) }
                catch (_: Exception) { Thread.sleep(100) }
            }
            return Result.success(Unit)
        }

        fun isAlive() = process?.isAlive == true

        fun stop() {
            process?.let { p ->
                // Aether spawns Psiphon as a child: note the tree first, give Aether up to
                // 2 s to stop it cleanly (SIGTERM), then SIGKILL whatever is left so a
                // Psiphon grandchild never outlives the stop.
                val kids = try {
                    app.slipnet.tunnel.ProcTree.pidOf(p)?.let { app.slipnet.tunnel.ProcTree.descendants(it) } ?: emptyList()
                } catch (_: Exception) { emptyList() }
                try {
                    p.destroy()
                    val maxWait = if (kids.isNotEmpty()) 2000 else 300
                    var waited = 0
                    while (p.isAlive && waited < maxWait) { Thread.sleep(100); waited += 100 }
                    if (p.isAlive) p.destroyForcibly()
                } catch (_: Exception) {}
                val left = kids.filter { app.slipnet.tunnel.ProcTree.isAlive(it) }
                if (left.isNotEmpty()) {
                    Log.w(TAG, "[$name] killing leftover child processes: $left")
                    app.slipnet.tunnel.ProcTree.kill(left)
                }
            }
            process = null
            listening = false
        }
    }

    data class ScanOutcome(val endpoint: String?, val exit: String?, val millis: Long, val log: List<String>)

    /**
     * Aether's own scanner: start the engine with a fresh sweep in [mode], wait
     * until a gateway passes its data check, then report it and stop.
     */
    fun scan(context: Context, node: V2rayNode, mode: String, onProgress: (String) -> Unit): Result<ScanOutcome> {
        val inst = Instance("scan")
        val lp = ServerSocket(0).use { it.localPort }
        val t0 = System.currentTimeMillis()
        val r = inst.start(context, node, "127.0.0.1", lp, null, timeoutMs = 240_000, scanMode = mode, forceScan = true) { line ->
            when {
                line.contains("candidate ok") -> onProgress(line.substringAfter("] ").trim())
                line.startsWith("[*] scan mode") || line.startsWith("[*] wireguard scan mode") -> onProgress(line.removePrefix("[*] "))
                line.startsWith("[+] selected") -> onProgress(line.removePrefix("[+] "))
                line.contains("provision") || line.contains("enroll") -> onProgress(line.removePrefix("[+] "))
            }
        }
        if (r.isFailure) return Result.failure(r.exceptionOrNull()!!)
        // Wait a moment for the exit line (country / colo)
        val until = System.currentTimeMillis() + 6000
        while (inst.exitInfo == null && System.currentTimeMillis() < until) Thread.sleep(150)
        val out = ScanOutcome(inst.selected, inst.exitInfo, System.currentTimeMillis() - t0, inst.log.toList())
        inst.stop()
        return Result.success(out)
    }

}
