# nilvpn

OpenVPN and L2TP/IPsec client for Nilmah net, built on
[govpn](https://github.com/bclswl0827/govpn) (MIT, pure Go, userspace, no TUN).
It exposes the tunnel as a local SOCKS5 proxy (CONNECT + UDP ASSOCIATE) and
resolves hostnames inside the tunnel.

    nilvpn run   -proto openvpn -config client.ovpn [-user U -pass P] -socks 127.0.0.1:10808
    nilvpn run   -proto l2tp -server HOST -psk KEY -user U -pass P -socks 127.0.0.1:10808
    nilvpn probe (same flags)            # connect, load a page, print JSON, exit
    nilvpn scan  -proto openvpn|l2tp -csv vpngate.csv -n 30 -c 5 [-country JP,KR]

CI clones govpn at the pinned commit, copies this file into
`examples/nilvpn/` and builds it for Android as `libnilvpn.so`.
