package app.slipnet.tunnel

import android.content.Context
import app.slipnet.tunnel.v2ray.CertPinner
import app.slipnet.tunnel.v2ray.V2rayNode
import app.slipnet.tunnel.v2ray.XrayConfigBuilder
import app.slipnet.util.AppLog as Log
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Runs Xray-core (libxray.so, shipped in jniLibs) as a child process.
 *
 * Xray exposes a local SOCKS5 inbound (TCP + UDP) on listenHost:listenPort;
 * tun2socks or proxy-only clients connect to it exactly like the old
 * VlessBridge. Because the app is excluded from its own VPN
 * (addDisallowedApplication), Xray's outbound sockets bypass the tunnel.
 */
object XrayBridge : XrayCore("default") {
    private val chainInstances = java.util.concurrent.ConcurrentHashMap<String, XrayCore>()

    /** A separate Xray process for a chain layer (several V2Ray layers can run at once). */
    fun createInstance(name: String): XrayCore {
        chainInstances.remove(name)?.stop()
        return XrayCore(name).also {
            it.debugLogging = debugLogging
            chainInstances[name] = it
        }
    }

    fun stopAll() {
        stop()
        chainInstances.values.forEach { it.stop() }
        chainInstances.clear()
    }

    fun anyRunning(): Boolean = isRunning() || chainInstances.values.any { it.isRunning() }

    fun allHealthy(): Boolean {
        val all = listOf<XrayCore>(this).filter { it.isRunning() } + chainInstances.values
        return all.isNotEmpty() && all.all { it.isClientHealthy() }
    }
}

open class XrayCore(private val instanceName: String) {
    companion object {
        private const val TAG = "XrayBridge"
        private const val BINARY_NAME = "libxray.so"
    }

    private var process: Process? = null
    /**
     * Credentials the Xray SOCKS inbound requires (proxy auth on), or null.
     * Only the Xray core enforces them; Clash/sing-box/Aether/nilvpn inbounds
     * stay open and accept hev's user/pass greeting anyway.
     */
    @Volatile var localAuth: Pair<String, String>? = null
        private set
    @Volatile var isReady = false
        private set
    @Volatile var lastError: String? = null
        private set
    private val recentLog = CopyOnWriteArrayList<String>()

    var debugLogging = false

    fun binaryPath(context: Context): String =
        context.applicationInfo.nativeLibraryDir + "/$BINARY_NAME"

    fun isAvailable(context: Context): Boolean = File(binaryPath(context)).exists()

    fun start(
        context: Context,
        node: V2rayNode,
        listenPort: Int,
        listenHost: String = "127.0.0.1",
        upstream: XrayConfigBuilder.Upstream? = null,
        /** Local proxy auth for the SOCKS inbound (Xray core only; see [localAuth]). */
        auth: Pair<String, String>? = null,
        /** Settings → Routing & DNS for this core (final layer only), or null for the built-in behaviour. */
        routing: app.slipnet.domain.model.RoutingOptions? = null
    ): Result<Unit> {
        stop()
        localAuth = null
        isReady = false
        lastError = null
        recentLog.clear()

        val bin = binaryPath(context)
        if (!File(bin).exists()) {
            return Result.failure(RuntimeException("Xray core not found in this build ($bin)"))
        }
        node.validate()?.let { return Result.failure(IllegalArgumentException(it)) }
        if (node.isAether) return startAether(context, node, listenPort, listenHost, upstream)
        if (node.isClash) return startClash(context, node, listenPort, listenHost, upstream, routing)
        if (node.isSingBox) return startSingBox(context, node, listenPort, listenHost, upstream, routing)
        if (node.isGoVpn) return startGoVpn(context, node, listenPort, listenHost, upstream)
        localAuth = auth?.takeIf { it.first.isNotEmpty() && it.second.isNotEmpty() }
        if (!waitForPortAvailable(listenPort)) {
            return Result.failure(RuntimeException("Port $listenPort is in use"))
        }

        return try {
            val workDir = File(context.filesDir, "xray").apply { mkdirs() }
            copyGeoAssets(context, workDir)

            // Resolve the server hostname with the system resolver (Xray's Go
            // resolver has no /etc/resolv.conf on Android). The hostname stays
            // as SNI / Host header.
            // Behind another chain layer the hostname is resolved by that layer.
            val resolved = if (upstream == null && !node.isCustom && !XrayConfigBuilder.isIpLiteral(node.address.trim())) {
                resolve(node.address.trim())
            } else null
            if (resolved != null) Log.i(TAG, "Resolved ${node.address} -> $resolved")

            // "Allow insecure" → pin the server's current certificate.
            var runNode = node
            if (needsAutoPin(node)) {
                val sni = CertPinner.effectiveSni(node)
                val pin = try {
                    CertPinner.fetchLeafSha256(
                        resolved ?: node.address.trim(), node.port, sni,
                        // Tor circuits can take a while to open: allow more time behind a layer.
                        timeoutMs = if (upstream != null) 45000 else 8000,
                        socksProxy = upstream?.let { java.net.InetSocketAddress(it.host, it.port) }
                    )
                } catch (e: Exception) {
                    return Result.failure(RuntimeException(
                        "TLS check to ${node.address}:${node.port}" +
                            (if (upstream != null) " through the previous chain layer" else "") +
                            " failed: ${e.message}"
                    ))
                }
                Log.i(TAG, "Allow insecure: pinned cert sha256=$pin")
                runNode = node.copy(pinnedCertSha256 = pin)
            }

            val config = XrayConfigBuilder.build(
                runNode, listenHost, listenPort, resolved,
                logLevel = if (debugLogging) "info" else "warning",
                forwardPort = findFreePort(),
                upstream = upstream,
                auth = localAuth,
                routing = routing,
                geoCodes = if (routing != null && routing.hasRules) geoCodes(workDir) else null,
                warn = { Log.w(TAG, it) }
            )
            val cfgFile = File(workDir, if (instanceName == "default") "config.json" else "config-$instanceName.json")
            cfgFile.writeText(config)

            Log.i(TAG, "Starting Xray: ${node.summary()} -> socks://$listenHost:$listenPort")
            val pb = ProcessBuilder(bin, "run", "-c", cfgFile.absolutePath)
            pb.directory(workDir)
            pb.environment()["XRAY_LOCATION_ASSET"] = workDir.absolutePath
            pb.environment()["XRAY_LOCATION_CONFIG"] = workDir.absolutePath
            pb.redirectErrorStream(true)
            val proc = pb.start()
            process = proc

            Thread({
                try {
                    val reader = BufferedReader(InputStreamReader(proc.inputStream))
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (debugLogging) Log.d(TAG, line) else if (line.contains("[Error]") || line.contains("Failed")) Log.w(TAG, line)
                        recentLog.add(line)
                        if (recentLog.size > 50) recentLog.removeAt(0)
                        if (line.contains(" started")) isReady = true
                        if (line.contains("Failed to start") || line.contains("failed to load config")) {
                            lastError = line.substringAfter("Failed to start: ").take(300)
                        }
                    }
                } catch (_: Exception) {
                }
            }, "xray-output").apply { isDaemon = true; start() }

            // Wait until Xray reports "started" or exits.
            val deadline = System.currentTimeMillis() + 8000
            while (System.currentTimeMillis() < deadline) {
                if (isReady) break
                if (!proc.isAlive) break
                Thread.sleep(50)
            }
            if (!proc.isAlive || !isReady) {
                val err = lastError ?: recentLog.lastOrNull { it.isNotBlank() } ?: "Xray did not start"
                stop()
                return Result.failure(RuntimeException("Xray: $err"))
            }
            Result.success(Unit)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start Xray", e)
            stop()
            Result.failure(e)
        }
    }

    private var aether: app.slipnet.tunnel.aether.Aether.Instance? = null
    private var clash: app.slipnet.tunnel.clash.Clash.Instance? = null
    private var govpn: app.slipnet.tunnel.govpn.GoVpn.Instance? = null
    private var singbox: app.slipnet.tunnel.singbox.SingBox.Instance? = null

    private fun startSingBox(
        context: Context, node: V2rayNode, listenPort: Int, listenHost: String,
        upstream: XrayConfigBuilder.Upstream?, routing: app.slipnet.domain.model.RoutingOptions? = null
    ): Result<Unit> {
        if (!waitForPortAvailable(listenPort)) return Result.failure(RuntimeException("Port $listenPort is in use"))
        val inst = app.slipnet.tunnel.singbox.SingBox.Instance(instanceName)
        singbox = inst
        val iran = if (routing != null && routing.hasRules) iranLists(context) else null
        val r = inst.start(context, node, listenHost, listenPort, upstream, routing = routing, iran = iran) { line ->
            if (debugLogging) Log.d(TAG, line)
            recentLog.add(line); if (recentLog.size > 50) recentLog.removeAt(0)
        }
        if (r.isFailure) { singbox = null; lastError = r.exceptionOrNull()?.message; return r }
        Log.i(TAG, "sing-box core ready")
        isReady = true
        return Result.success(Unit)
    }

    private fun startGoVpn(
        context: Context, node: V2rayNode, listenPort: Int, listenHost: String,
        upstream: XrayConfigBuilder.Upstream?
    ): Result<Unit> {
        if (!waitForPortAvailable(listenPort)) return Result.failure(RuntimeException("Port $listenPort is in use"))
        val inst = app.slipnet.tunnel.govpn.GoVpn.Instance(instanceName)
        govpn = inst
        val r = inst.start(context, node, listenHost, listenPort, if (upstream != null) 60_000 else 45_000, upstream) { line ->
            if (debugLogging) Log.d(TAG, line)
            recentLog.add(line); if (recentLog.size > 50) recentLog.removeAt(0)
        }
        if (r.isFailure) { govpn = null; lastError = r.exceptionOrNull()?.message; return r }
        Log.i(TAG, "${app.slipnet.tunnel.govpn.GoVpn.label(node)} ready, tunnel address ${inst.address ?: "?"}")
        isReady = true
        return Result.success(Unit)
    }

    /** Proxy the Clash core uses right now (for Auto / Fallback), or null. */
    fun clashCurrent(): String? = clash?.current()

    private fun startClash(
        context: Context, node: V2rayNode, listenPort: Int, listenHost: String,
        upstream: XrayConfigBuilder.Upstream?, routing: app.slipnet.domain.model.RoutingOptions? = null
    ): Result<Unit> {
        if (!waitForPortAvailable(listenPort)) return Result.failure(RuntimeException("Port $listenPort is in use"))
        val inst = app.slipnet.tunnel.clash.Clash.Instance(instanceName)
        clash = inst
        // mihomo reads geosite/geoip rules from GeoSite.dat / GeoIP.dat (same files as Xray)
        val geoDir = if (routing != null && routing.hasRules) File(context.filesDir, "xray").apply { mkdirs(); copyGeoAssets(context, this) } else null
        val r = inst.start(context, node, listenHost, listenPort, upstream, routing = routing, geoDir = geoDir) { line ->
            if (debugLogging) Log.d(TAG, line)
            recentLog.add(line); if (recentLog.size > 50) recentLog.removeAt(0)
        }
        if (r.isFailure) { clash = null; lastError = r.exceptionOrNull()?.message; return r }
        Log.i(TAG, "Clash core ready, using ${inst.current() ?: "?"}")
        isReady = true
        return Result.success(Unit)
    }

    private fun startAether(
        context: Context, node: V2rayNode, listenPort: Int, listenHost: String,
        upstream: XrayConfigBuilder.Upstream?
    ): Result<Unit> {
        if (!waitForPortAvailable(listenPort)) return Result.failure(RuntimeException("Port $listenPort is in use"))
        val inst = app.slipnet.tunnel.aether.Aether.Instance(instanceName)
        aether = inst
        val r = inst.start(context, node, if (listenHost == "0.0.0.0") "0.0.0.0" else listenHost, listenPort, upstream) { line ->
            if (debugLogging) Log.d(TAG, line)
            recentLog.add(line); if (recentLog.size > 50) recentLog.removeAt(0)
            if (line.startsWith("[-]")) lastError = line.removePrefix("[-]").trim().take(300)
        }
        if (r.isFailure) { aether = null; lastError = r.exceptionOrNull()?.message; return r }
        Log.i(TAG, "Aether ready via ${inst.selected ?: "?"} exit ${inst.exitInfo ?: "?"}")
        isReady = true
        return Result.success(Unit)
    }

    /** Validate a node with `xray run -test`. Returns null when OK, else the error text. */
    /** Extra line for a successful test (latency, exit flag and IP), when the core reports one. */
    @Volatile var lastTestInfo: String? = null

    fun testConfig(context: Context, node: V2rayNode): String? {
        lastTestInfo = null
        node.validate()?.let { return it }
        if (node.isGoVpn) {
            val p = app.slipnet.tunnel.govpn.GoVpn.probe(context, node)
            lastTestInfo = if (p.ok) listOfNotNull("${p.ms} ms", app.slipnet.tunnel.finder.ProxyDelay.exitLabel(p.exitIp, p.loc)).joinToString(" · ") else null
            return if (p.ok) null else (p.error ?: "No traffic through the tunnel")
        }
        if (node.isSingBox) {
            val inst = app.slipnet.tunnel.singbox.SingBox.Instance("test-$instanceName")
            val lp = java.net.ServerSocket(0).use { it.localPort }
            val r = inst.start(context, node, "127.0.0.1", lp, null)
            return try {
                if (r.isFailure) r.exceptionOrNull()?.message ?: "sing-box core did not start"
                else {
                    var best: Long? = null; var err: String? = null
                    repeat(2) {
                        try { val ms = app.slipnet.tunnel.finder.ProxyDelay.httpViaSocks("127.0.0.1", lp, null, "cp.cloudflare.com", "/generate_204", 12000); best = minOf(best ?: ms, ms) }
                        catch (e: Exception) { err = e.message }
                    }
                    if (best == null) "Core started but no outbound answered" + (err?.let { " ($it)" } ?: "")
                    else {
                        val exit = try { app.slipnet.tunnel.finder.ProxyDelay.exitViaSocks("127.0.0.1", lp, null, 10000) } catch (_: Exception) { null }
                        lastTestInfo = listOfNotNull("$best ms", inst.current(), exit?.let { app.slipnet.tunnel.finder.ProxyDelay.exitLabel(it.first, it.second) }).joinToString(" · ")
                        null
                    }
                }
            } finally { inst.stop() }
        }
        if (node.isClash) {
            val inst = app.slipnet.tunnel.clash.Clash.Instance("test-$instanceName")
            val lp = java.net.ServerSocket(0).use { it.localPort }
            val r = inst.start(context, node, "127.0.0.1", lp, null)
            return try {
                if (r.isFailure) r.exceptionOrNull()?.message ?: "Clash core did not start"
                else if (probe("127.0.0.1", lp, 12000).isSuccess) null
                else "Core started but no proxy answered (${inst.current() ?: "none"})"
            } finally { inst.stop() }
        }
        if (node.isAether) {
            val inst = app.slipnet.tunnel.aether.Aether.Instance("test-$instanceName")
            val lp = java.net.ServerSocket(0).use { it.localPort }
            val r = inst.start(context, node, "127.0.0.1", lp, null)
            return try {
                if (r.isFailure) r.exceptionOrNull()?.message ?: "Aether did not start"
                else if (app.slipnet.tunnel.masque.Masque.socksHttp("127.0.0.1", lp, 12000)) null
                else "Tunnel up but no traffic"
            } finally { inst.stop() }
        }
        val bin = binaryPath(context)
        if (!File(bin).exists()) return "Xray core not found in this build"
        if (node.isMasque) {
            return if (app.slipnet.tunnel.masque.Masque.verify(context, node, node.address.trim(), node.port) != null) null
            else "No MASQUE connection through ${node.address}:${node.port} (${if (node.mode == "h2") "HTTP/2" else "HTTP/3"})"
        }
        return try {
            val workDir = File(context.filesDir, "xray").apply { mkdirs() }
            copyGeoAssets(context, workDir)
            val f = File(workDir, "test-$instanceName.json")
            f.writeText(XrayConfigBuilder.build(node, "127.0.0.1", 10999))
            val pb = ProcessBuilder(bin, "run", "-test", "-c", f.absolutePath)
            pb.environment()["XRAY_LOCATION_ASSET"] = workDir.absolutePath
            pb.redirectErrorStream(true)
            val p = pb.start()
            val out = p.inputStream.bufferedReader().readText()
            p.waitFor()
            if (out.contains("Configuration OK")) null
            else out.lines().lastOrNull { it.isNotBlank() }?.substringAfter("Failed to start: ") ?: "Invalid config"
        } catch (e: Exception) {
            e.message ?: "Test failed"
        }
    }

    private fun needsAutoPin(node: V2rayNode): Boolean =
        !node.isCustom && node.allowInsecure && node.pinnedCertSha256.isBlank() &&
            node.security == V2rayNode.SEC_TLS && node.protocol != V2rayNode.PROTOCOL_HYSTERIA2

    fun stop() {
        aether?.stop(); aether = null
        clash?.stop(); clash = null
        govpn?.stop(); govpn = null
        singbox?.stop(); singbox = null
        process?.let { p ->
            try {
                p.destroy()
                Thread.sleep(300)
                if (p.isAlive) p.destroyForcibly()
            } catch (e: Exception) {
                Log.w(TAG, "Error stopping Xray: ${e.message}")
            }
        }
        process = null
        isReady = false
    }

    fun isRunning(): Boolean = process?.isAlive == true || aether?.isAlive() == true || clash?.isAlive() == true || govpn?.isAlive() == true || singbox?.isAlive() == true

    fun isClientHealthy(): Boolean = isRunning() && isReady

    /** Quick end-to-end check: SOCKS5 CONNECT through Xray to a well-known host. */
    fun probe(listenHost: String, listenPort: Int, timeoutMs: Int = 10000): Result<Unit> {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(if (listenHost == "0.0.0.0") "127.0.0.1" else listenHost, listenPort), 3000)
                s.soTimeout = timeoutMs
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                val auth = localAuth
                out.write(if (auth != null) byteArrayOf(5, 1, 2) else byteArrayOf(5, 1, 0)); out.flush()
                val greet = ByteArray(2)
                if (inp.read(greet) != 2) return Result.failure(RuntimeException("SOCKS handshake failed"))
                if (greet[1].toInt() == 2 && auth != null) {
                    val u = auth.first.toByteArray(); val p = auth.second.toByteArray()
                    out.write(byteArrayOf(1, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p); out.flush()
                    val ar = ByteArray(2)
                    if (inp.read(ar) != 2 || ar[1].toInt() != 0) return Result.failure(RuntimeException("SOCKS auth failed"))
                } else if (greet[1].toInt() != 0) return Result.failure(RuntimeException("SOCKS handshake failed"))
                val host = "www.gstatic.com".toByteArray()
                out.write(byteArrayOf(5, 1, 0, 3, host.size.toByte()) + host + byteArrayOf(0, 80)); out.flush()
                val rep = ByteArray(10)
                if (inp.read(rep) < 2 || rep[1].toInt() != 0) return Result.failure(RuntimeException("SOCKS connect failed"))
                out.write("GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n".toByteArray()); out.flush()
                val buf = ByteArray(64)
                val n = inp.read(buf)
                if (n > 0 && String(buf, 0, n).startsWith("HTTP/")) Result.success(Unit)
                else Result.failure(RuntimeException("No response through the server"))
            }
        } catch (e: Exception) {
            Result.failure(RuntimeException(e.message ?: "probe failed"))
        }
    }

    private fun resolve(host: String): String? = try {
        val all = InetAddress.getAllByName(host)
        (all.firstOrNull { it is Inet4Address } ?: all.firstOrNull())?.hostAddress
    } catch (e: Exception) {
        Log.w(TAG, "Cannot resolve $host: ${e.message}")
        null
    }

    /** (geoip codes, geosite codes) in [dir]'s geo files; empty sets when a file is missing (then nothing is filtered). */
    private fun geoCodes(dir: File): Pair<Set<String>, Set<String>> =
        GeoCodeCache.get(File(dir, "geoip.dat")) to GeoCodeCache.get(File(dir, "geosite.dat"))

    /** Bundled Iran lists (assets/geo/ir.domains, ir.cidr) for sing-box, which has no geo database. */
    private fun iranLists(context: Context): Pair<List<String>, List<String>>? = try {
        fun read(n: String) = context.assets.open("geo/$n").bufferedReader().readLines()
            .map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
        read("ir.domains").map { it.trimStart('.') }.filter { it.isNotEmpty() }.distinct() to
            read("ir.cidr").mapNotNull { app.slipnet.domain.model.RouteRules.cidr(it) }
    } catch (_: Exception) { null }

    private fun copyGeoAssets(context: Context, dir: File) {
        // Re-copy after an app update so newer geo files replace the old ones.
        val installed = try { context.packageManager.getPackageInfo(context.packageName, 0).lastUpdateTime } catch (_: Exception) { 0L }
        for (name in listOf("geoip.dat", "geosite.dat")) {
            try {
                val target = File(dir, name)
                if (target.exists() && target.length() > 0 && target.lastModified() >= installed) continue
                context.assets.open("xray/$name").use { input ->
                    val tmp = File(dir, "$name.tmp")
                    tmp.outputStream().use { input.copyTo(it) }
                    tmp.renameTo(target)
                }
            } catch (_: Exception) {
                // Geo files are optional; only custom configs with geoip:/geosite: rules need them.
            }
        }
    }

    private fun findFreePort(): Int = try {
        ServerSocket(0).use { it.localPort }
    } catch (_: Exception) {
        10899
    }

    private fun waitForPortAvailable(port: Int, maxWaitMs: Long = 5000): Boolean {
        val start = System.currentTimeMillis()
        while (System.currentTimeMillis() - start < maxWaitMs) {
            if (!isPortInUse(port)) return true
            Thread.sleep(200)
        }
        return !isPortInUse(port)
    }

    private fun isPortInUse(port: Int): Boolean = try {
        ServerSocket(port).use { false }
    } catch (_: Exception) {
        true
    }
}

/** Codes in a geo .dat file, cached by size and mtime (reading geosite.dat takes ~100 ms). */
internal object GeoCodeCache {
    private val cache = java.util.concurrent.ConcurrentHashMap<String, Triple<Long, Long, Set<String>>>()
    fun get(f: File): Set<String> {
        if (!f.exists()) return emptySet()
        val c = cache[f.absolutePath]
        if (c != null && c.first == f.length() && c.second == f.lastModified()) return c.third
        val codes = app.slipnet.domain.model.GeoCodes.read(f)
        cache[f.absolutePath] = Triple(f.length(), f.lastModified(), codes)
        return codes
    }
}
