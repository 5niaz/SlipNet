package app.slipnet.tunnel.v2ray

import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Xray 26 removed "allowInsecure". To keep "Allow insecure" configs working
 * (self-signed certs, decoy SNI) the app reads the server's current leaf
 * certificate and pins its SHA-256 (pinnedPeerCertSha256) for this session.
 */
object CertPinner {
    fun fetchLeafSha256(host: String, port: Int, sni: String?, timeoutMs: Int = 8000,
                        socksProxy: InetSocketAddress? = null): String {
        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, trustAll, SecureRandom())
        val rawSocket = if (socksProxy != null) Socket(java.net.Proxy(java.net.Proxy.Type.SOCKS, socksProxy)) else Socket()
        rawSocket.use { raw ->
            val target = if (socksProxy != null) InetSocketAddress.createUnresolved(host, port) else InetSocketAddress(host, port)
            raw.connect(target, timeoutMs)
            raw.soTimeout = timeoutMs
            val ssl = ctx.socketFactory.createSocket(raw, sni?.takeIf { it.isNotBlank() } ?: host, port, true) as SSLSocket
            ssl.use {
                if (!sni.isNullOrBlank() && !XrayConfigBuilder.isIpLiteral(sni)) {
                    val params = it.sslParameters
                    params.serverNames = listOf(SNIHostName(sni))
                    it.sslParameters = params
                }
                it.startHandshake()
                val leaf = it.session.peerCertificates.first()
                val digest = MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
                return digest.joinToString("") { b -> "%02x".format(b) }
            }
        }
    }

    /** SNI Xray will send for this node (same defaults as XrayConfigBuilder). */
    fun effectiveSni(node: V2rayNode): String =
        node.sni.trim().ifBlank { node.host.trim().ifBlank { node.address.trim() } }
}
