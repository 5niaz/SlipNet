package app.slipnet.domain.model

import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket

/**
 * Central rules for local listening ports (no Android deps).
 *
 * The user's SOCKS5 port P is the anchor. Bridges use fixed offsets from it:
 * - P: user-facing SOCKS5 (single profiles and the chain's final layer)
 * - P+1: internal port of combo/single types (DNSTT/VayDNS/Slipstream/Naive/Soar,
 *   DNSTT+SSH etc.)
 * - P..P+3: chain layers (up to 4), P+chainSize (..P+4): chain internal port
 *   of the final layer (DNSTT/VayDNS/Slipstream/Naive/Soar)
 * Tor/Snowflake/lyrebird ports and every core's controller/test port are
 * allocated dynamically ([freePort]) and avoid the reserved block.
 *
 * So [P, P+RESERVED_SPAN-1] must be free of every other configured port
 * (the HTTP proxy port) and must fit below 65536.
 */
object PortPlan {
    /** Ports P..P+5 are reserved for the user port, chain layers and internal bridge ports. */
    const val RESERVED_SPAN = 6

    /** Highest SOCKS5 port that leaves room for the reserved block. */
    const val MAX_SOCKS_PORT = 65535 - (RESERVED_SPAN - 1)

    const val MIN_PORT = 1024

    fun reserved(socksPort: Int): IntRange = socksPort until socksPort + RESERVED_SPAN

    /** Error for the SOCKS5 port alone, or null. */
    fun socksPortError(socksPort: Int): String? = when {
        socksPort < MIN_PORT -> "Use a port from $MIN_PORT to $MAX_SOCKS_PORT"
        socksPort > MAX_SOCKS_PORT -> "Use a port from $MIN_PORT to $MAX_SOCKS_PORT (the next ${RESERVED_SPAN - 1} ports are used internally)"
        else -> null
    }

    /** Error for the HTTP proxy port against the SOCKS5 port, or null. */
    fun httpPortError(socksPort: Int, httpPort: Int): String? = when {
        httpPort < MIN_PORT || httpPort > 65535 -> "Use a port from $MIN_PORT to 65535"
        httpPort in reserved(socksPort) ->
            "HTTP port must not be in ${socksPort}–${socksPort + RESERVED_SPAN - 1} (SOCKS5 port and the ports after it are used internally)"
        else -> null
    }

    /**
     * Error for the whole port configuration at connect time, or null.
     * [httpEnabled] = HTTP proxy or "append HTTP proxy to VPN" is on.
     */
    fun configError(socksPort: Int, httpPort: Int, httpEnabled: Boolean): String? {
        socksPortError(socksPort)?.let { return "Proxy port $socksPort: $it" }
        if (httpEnabled) httpPortError(socksPort, httpPort)?.let { return "HTTP proxy port $httpPort: $it" }
        return null
    }

    /**
     * A free loopback port outside [avoid] (e.g. the reserved block and the
     * HTTP port). The port is released before returning, so bind it soon.
     */
    fun freePort(avoid: Collection<Int> = emptyList(), host: String = "127.0.0.1"): Int {
        repeat(32) {
            val p = try {
                ServerSocket().use { s ->
                    s.reuseAddress = false
                    s.bind(InetSocketAddress(InetAddress.getByName(host), 0))
                    s.localPort
                }
            } catch (_: Exception) { 0 }
            if (p > 0 && p !in avoid) return p
        }
        return ServerSocket(0).use { it.localPort }
    }

    /** Ports a dynamically allocated internal port must avoid for this configuration. */
    fun avoidSet(socksPort: Int, httpPort: Int?): Set<Int> =
        reserved(socksPort).toSet() + listOfNotNull(httpPort)
}
