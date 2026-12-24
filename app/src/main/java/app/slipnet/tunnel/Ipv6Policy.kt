package app.slipnet.tunnel

/**
 * Process-wide IPv6 policy for the current connection, set from
 * Settings → Network → IPv6 before the tunnel starts.
 *
 * - Block (default, [allowIpv6] = false): IPv6 is still captured by the VPN
 *   (::/0 is routed into the TUN, so nothing leaks on dual-stack networks),
 *   but hev-socks5-tunnel answers every IPv6 packet with ICMPv6 "administratively
 *   prohibited", AAAA lookups get an empty (NODATA) answer, and the bridges
 *   refuse IPv6 SOCKS CONNECTs. Apps use IPv4 only.
 * - Through tunnel ([allowIpv6] = true): IPv6 packets go through tun2socks to
 *   the proxy as SOCKS5 ATYP 0x04 requests, AAAA answers pass through, and the
 *   server decides whether it can reach the IPv6 destination.
 */
object Ipv6Policy {
    @Volatile
    var allowIpv6: Boolean = false

    /**
     * IPv6 allowed for a connection: the user's setting, except when Tor faces
     * the apps (Tor is IPv4-only in every IPv6 mode).
     */
    fun allowFor(settingAllowsIpv6: Boolean, torFacesApps: Boolean): Boolean =
        settingAllowsIpv6 && !torFacesApps

    /** True when [payload] is an AAAA query that must be answered locally with NODATA. */
    fun blockAaaa(payload: ByteArray): Boolean = !allowIpv6 && DnsUtils.isAAAAQuery(payload)

    /** True when an IPv6 (ATYP 0x04) SOCKS CONNECT must be refused. */
    fun rejectIpv6Connect(): Boolean = !allowIpv6
}
