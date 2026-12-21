// nilvpn: OpenVPN and L2TP/IPsec client for Nilmah net.
// It runs govpn (MIT, userspace, no TUN) and exposes the tunnel as a local
// SOCKS5 proxy (CONNECT + UDP ASSOCIATE). Hostnames are resolved inside the
// tunnel. Modes: run, probe, scan.

// Old OpenVPN/SoftEther servers may still use RSA keys under 1024 bits,
// which newer Go refuses by default; OpenVPN clients accept them.
// (tlsrsakex/tls3des GODEBUGs were removed in Go 1.27.)
//go:debug rsa1024min=0
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bclswl0827/govpn"
	"github.com/bclswl0827/govpn/protocols/l2tp"
	"github.com/bclswl0827/govpn/protocols/openvpn"
)

type opts struct {
	proto, config, server, psk, user, pass, socks, dns, socksUser, socksPass string
	bootstrap                                                                string
	upstream                                                                 string
	timeout                                                                  time.Duration
	verbose                                                                  bool
}

func addCommon(fs *flag.FlagSet, o *opts) {
	fs.StringVar(&o.proto, "proto", "openvpn", "openvpn | l2tp")
	fs.StringVar(&o.config, "config", "", "OpenVPN .ovpn file")
	fs.StringVar(&o.server, "server", "", "L2TP server host")
	fs.StringVar(&o.psk, "psk", "vpn", "L2TP IPsec pre-shared key")
	fs.StringVar(&o.user, "user", "", "username")
	fs.StringVar(&o.pass, "pass", "", "password")
	fs.StringVar(&o.socks, "socks", "127.0.0.1:10808", "local SOCKS5 listen address")
	fs.StringVar(&o.socksUser, "socks-user", "", "local SOCKS5 username")
	fs.StringVar(&o.socksPass, "socks-pass", "", "local SOCKS5 password")
	fs.StringVar(&o.dns, "dns", "1.1.1.1,8.8.8.8", "DNS servers used inside the tunnel")
	fs.DurationVar(&o.timeout, "timeout", 25*time.Second, "handshake timeout")
	fs.BoolVar(&o.verbose, "v", false, "verbose engine log")
	fs.StringVar(&o.upstream, "upstream", "", "upstream SOCKS5 proxy host:port (OpenVPN dials through it; [user:pass@]host:port)")
	fs.StringVar(&o.bootstrap, "bootstrap-dns", "", "host DNS servers for resolving the VPN server name (comma)")
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: nilvpn run|probe|scan [flags]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	var o opts
	addCommon(fs, &o)
	csvPath := fs.String("csv", "", "scan: VPN Gate CSV file")
	limit := fs.Int("n", 40, "scan: max servers to try")
	conc := fs.Int("c", 6, "scan: concurrency")
	country := fs.String("country", "", "scan: only these country codes (comma)")
	_ = fs.Parse(os.Args[2:])
	setBootstrap(o.bootstrap)
	switch cmd {
	case "run":
		os.Exit(run(o))
	case "probe":
		os.Exit(probeCmd(o))
	case "scan":
		os.Exit(scan(o, *csvPath, *limit, *conc, *country))
	default:
		fmt.Fprintln(os.Stderr, "unknown command", cmd)
		os.Exit(2)
	}
}

func logger(o opts) *log.Logger {
	if o.verbose {
		return log.New(os.Stderr, "", log.LstdFlags)
	}
	return nil
}

func start(ctx context.Context, o opts, ovpn []byte) (*govpn.Session, error) {
	hctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	switch o.proto {
	case "openvpn":
		if ovpn == nil {
			b, err := os.ReadFile(o.config)
			if err != nil {
				return nil, err
			}
			ovpn = b
		}
		ovpn, inUser, inPass := prepOvpn(ovpn)
		cfg, err := openvpn.ParseConfig(ovpn)
		if err != nil {
			return nil, fmt.Errorf("ovpn parse: %w", err)
		}
		if cfg.TLSVersionMin == 0 && (cfg.TLSVersionMax == 0 || cfg.TLSVersionMax >= tls.VersionTLS10) {
			// OpenVPN 2.4/2.5 and SoftEther accept TLS 1.0+ unless the config says otherwise.
			cfg.TLSVersionMin = tls.VersionTLS10
		}
		if len(cfg.Cert) != 0 && len(cfg.Key) == 0 {
			cfg.Cert = nil // a <cert> without <key> is unusable; the server must not need a client cert
		}
		if o.user != "" {
			cfg.Username = o.user
			cfg.Password = o.pass
		} else if inUser != "" {
			cfg.Username, cfg.Password = inUser, inPass
		} else if bytes.Contains(ovpn, []byte("auth-user-pass")) && cfg.Username == "" {
			cfg.Username, cfg.Password = "vpn", "vpn"
		}
		cfg.Logger = logger(o)
		if o.upstream != "" {
			up := o.upstream
			cfg.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
				return socksDial(ctx, up, network, address)
			}
		}
		return openvpn.NewClient(*cfg).Start(hctx)
	case "l2tp":
		if o.upstream != "" {
			return nil, errors.New("L2TP/IPsec can't run behind another layer (IPsec needs direct UDP 500/4500); use OpenVPN or put L2TP first")
		}
		user, pass := o.user, o.pass
		if user == "" {
			user, pass = "vpn", "vpn"
		}
		return l2tp.NewClient(l2tp.Config{
			Server: o.server, PSK: o.psk, Username: user, Password: pass,
			Timeout: o.timeout, Logger: logger(o),
		}).Start(hctx)
	}
	return nil, fmt.Errorf("unknown proto %q", o.proto)
}

// ---------- DNS inside the tunnel ----------

type tunnelDNS struct {
	s       *govpn.Session
	servers []string
	mu      sync.Mutex
	cache   map[string]cached
}

type cached struct {
	ip  netip.Addr
	exp time.Time
}

func newDNS(s *govpn.Session, list string) *tunnelDNS {
	var servers []string
	for _, v := range strings.Split(list, ",") {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if !strings.Contains(v, ":") {
			v += ":53"
		}
		servers = append(servers, v)
	}
	return &tunnelDNS{s: s, servers: servers, cache: map[string]cached{}}
}

func buildQuery(id uint16, name string, qtype uint16) []byte {
	var b bytes.Buffer
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h[0:], id)
	binary.BigEndian.PutUint16(h[2:], 0x0100)
	binary.BigEndian.PutUint16(h[4:], 1)
	b.Write(h)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b.WriteByte(byte(len(l)))
		b.WriteString(l)
	}
	b.WriteByte(0)
	t := make([]byte, 4)
	binary.BigEndian.PutUint16(t[0:], qtype)
	binary.BigEndian.PutUint16(t[2:], 1)
	b.Write(t)
	return b.Bytes()
}

func skipName(m []byte, off int) int {
	for off < len(m) {
		l := int(m[off])
		if l == 0 {
			return off + 1
		}
		if l&0xC0 == 0xC0 {
			return off + 2
		}
		off += l + 1
	}
	return -1
}

func parseA(m []byte) (netip.Addr, uint32, bool) {
	if len(m) < 12 {
		return netip.Addr{}, 0, false
	}
	qd := int(binary.BigEndian.Uint16(m[4:]))
	an := int(binary.BigEndian.Uint16(m[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		off = skipName(m, off)
		if off < 0 {
			return netip.Addr{}, 0, false
		}
		off += 4
	}
	for i := 0; i < an && off < len(m); i++ {
		off = skipName(m, off)
		if off < 0 || off+10 > len(m) {
			return netip.Addr{}, 0, false
		}
		typ := binary.BigEndian.Uint16(m[off:])
		ttl := binary.BigEndian.Uint32(m[off+4:])
		rl := int(binary.BigEndian.Uint16(m[off+8:]))
		off += 10
		if off+rl > len(m) {
			return netip.Addr{}, 0, false
		}
		if typ == 1 && rl == 4 {
			a, _ := netip.AddrFromSlice(m[off : off+4])
			return a, ttl, true
		}
		off += rl
	}
	return netip.Addr{}, 0, false
}

func (d *tunnelDNS) exchange(ctx context.Context, server string, q []byte) ([]byte, error) {
	c, err := d.s.DialContext(ctx, "udp4", server)
	if err == nil {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err = c.Write(q); err == nil {
			buf := make([]byte, 1500)
			n, rerr := c.Read(buf)
			if rerr == nil {
				return buf[:n], nil
			}
			err = rerr
		}
	}
	// TCP fallback
	tc, terr := d.s.DialContext(ctx, "tcp4", server)
	if terr != nil {
		return nil, err
	}
	defer tc.Close()
	_ = tc.SetDeadline(time.Now().Add(6 * time.Second))
	l := make([]byte, 2)
	binary.BigEndian.PutUint16(l, uint16(len(q)))
	if _, err := tc.Write(append(l, q...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(tc, l); err != nil {
		return nil, err
	}
	r := make([]byte, binary.BigEndian.Uint16(l))
	_, err = io.ReadFull(tc, r)
	return r, err
}

func (d *tunnelDNS) lookup(ctx context.Context, host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap(), nil
	}
	d.mu.Lock()
	if c, ok := d.cache[host]; ok && time.Now().Before(c.exp) {
		d.mu.Unlock()
		return c.ip, nil
	}
	d.mu.Unlock()
	var last error = errors.New("no answer")
	for _, srv := range d.servers {
		q := buildQuery(uint16(time.Now().UnixNano()), host, 1)
		r, err := d.exchange(ctx, srv, q)
		if err != nil {
			last = err
			continue
		}
		if a, ttl, ok := parseA(r); ok {
			if ttl < 60 {
				ttl = 60
			}
			d.mu.Lock()
			d.cache[host] = cached{a, time.Now().Add(time.Duration(ttl) * time.Second)}
			d.mu.Unlock()
			return a, nil
		}
		last = fmt.Errorf("no A record for %s", host)
	}
	return netip.Addr{}, last
}

func (d *tunnelDNS) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ip, err := d.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	n := network
	if ip.Is4() {
		n += "4"
	} else {
		n += "6"
	}
	return d.s.DialContext(ctx, n, net.JoinHostPort(ip.String(), port))
}

// ---------- SOCKS5 server ----------

func serveSOCKS(ctx context.Context, ln net.Listener, d *tunnelDNS, user, pass string) error {
	go func() { <-ctx.Done(); _ = ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer c.Close()
			_ = handleSOCKS(ctx, c, d, user, pass)
		}()
	}
}

func readAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	}
	return "", errors.New("bad atyp")
}

func reply(c net.Conn, code byte, a *net.TCPAddr) {
	ip := net.IPv4zero.To4()
	port := 0
	if a != nil {
		if v4 := a.IP.To4(); v4 != nil {
			ip = v4
		}
		port = a.Port
	}
	b := []byte{5, code, 0, 1}
	b = append(b, ip...)
	b = append(b, byte(port>>8), byte(port))
	_, _ = c.Write(b)
}

func handleSOCKS(ctx context.Context, c net.Conn, d *tunnelDNS, user, pass string) error {
	br := bufio.NewReader(c)
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	h := make([]byte, 2)
	if _, err := io.ReadFull(br, h); err != nil || h[0] != 5 {
		return errors.New("not socks5")
	}
	methods := make([]byte, h[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return err
	}
	if user != "" {
		if !bytes.Contains(methods, []byte{2}) {
			_, _ = c.Write([]byte{5, 0xFF})
			return errors.New("auth required")
		}
		_, _ = c.Write([]byte{5, 2})
		v := make([]byte, 2)
		if _, err := io.ReadFull(br, v); err != nil {
			return err
		}
		u := make([]byte, v[1])
		io.ReadFull(br, u)
		pl := make([]byte, 1)
		io.ReadFull(br, pl)
		p := make([]byte, pl[0])
		io.ReadFull(br, p)
		if string(u) != user || string(p) != pass {
			_, _ = c.Write([]byte{1, 1})
			return errors.New("bad auth")
		}
		_, _ = c.Write([]byte{1, 0})
	} else {
		_, _ = c.Write([]byte{5, 0})
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return err
	}
	host, err := readAddr(br, req[3])
	if err != nil {
		return err
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return err
	}
	port := int(binary.BigEndian.Uint16(pb))
	switch req[1] {
	case 1: // CONNECT
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		rc, err := d.dial(dctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		cancel()
		if err != nil {
			reply(c, 5, nil)
			return err
		}
		defer rc.Close()
		reply(c, 0, &net.TCPAddr{IP: net.IPv4zero, Port: 0})
		_ = c.SetDeadline(time.Time{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			if br.Buffered() > 0 {
				b, _ := br.Peek(br.Buffered())
				rc.Write(b)
				br.Discard(len(b))
			}
			io.Copy(rc, c)
			if cw, ok := rc.(interface{ CloseWrite() error }); ok {
				cw.CloseWrite()
			}
		}()
		io.Copy(c, rc)
		if cw, ok := c.(*net.TCPConn); ok {
			cw.CloseWrite()
		}
		wg.Wait()
		return nil
	case 3: // UDP ASSOCIATE
		return udpAssociate(ctx, c, d)
	}
	reply(c, 7, nil)
	return errors.New("unsupported command")
}

func udpAssociate(ctx context.Context, c net.Conn, d *tunnelDNS) error {
	local := c.LocalAddr().(*net.TCPAddr)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Port: 0})
	if err != nil {
		reply(c, 1, nil)
		return err
	}
	defer uc.Close()
	reply(c, 0, &net.TCPAddr{IP: local.IP, Port: uc.LocalAddr().(*net.UDPAddr).Port})
	_ = c.SetDeadline(time.Time{})
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { io.Copy(io.Discard, c); cancel(); uc.Close() }()

	var mu sync.Mutex
	var client *net.UDPAddr
	conns := map[string]net.Conn{}
	defer func() {
		mu.Lock()
		for _, v := range conns {
			v.Close()
		}
		mu.Unlock()
	}()
	buf := make([]byte, 65535)
	for {
		n, from, err := uc.ReadFromUDP(buf)
		if err != nil {
			return nil
		}
		if n < 10 || buf[2] != 0 {
			continue
		}
		mu.Lock()
		client = from
		mu.Unlock()
		r := bytes.NewReader(buf[3:n])
		atyp := buf[3]
		r.ReadByte()
		host, err := readAddr(r, atyp)
		if err != nil {
			continue
		}
		pb := make([]byte, 2)
		if _, err := io.ReadFull(r, pb); err != nil {
			continue
		}
		port := int(binary.BigEndian.Uint16(pb))
		payload := make([]byte, r.Len())
		r.Read(payload)
		key := net.JoinHostPort(host, strconv.Itoa(port))
		mu.Lock()
		rc := conns[key]
		mu.Unlock()
		if rc == nil {
			dctx, dc := context.WithTimeout(actx, 8*time.Second)
			rc, err = d.dial(dctx, "udp", key)
			dc()
			if err != nil {
				continue
			}
			mu.Lock()
			conns[key] = rc
			mu.Unlock()
			hdr := []byte{0, 0, 0}
			if ip, e := netip.ParseAddr(host); e == nil && ip.Is4() {
				hdr = append(hdr, 1)
				hdr = append(hdr, ip.AsSlice()...)
			} else if e == nil {
				hdr = append(hdr, 4)
				hdr = append(hdr, ip.AsSlice()...)
			} else {
				hdr = append(hdr, 3, byte(len(host)))
				hdr = append(hdr, host...)
			}
			hdr = append(hdr, byte(port>>8), byte(port))
			go func(rc net.Conn, hdr []byte, key string) {
				b := make([]byte, 65535)
				for {
					_ = rc.SetReadDeadline(time.Now().Add(2 * time.Minute))
					m, err := rc.Read(b)
					if err != nil {
						mu.Lock()
						delete(conns, key)
						mu.Unlock()
						rc.Close()
						return
					}
					mu.Lock()
					to := client
					mu.Unlock()
					uc.WriteToUDP(append(append([]byte{}, hdr...), b[:m]...), to)
				}
			}(rc, hdr, key)
		}
		rc.Write(payload)
	}
}

// ---------- probe ----------

type probeResult struct {
	OK      bool   `json:"ok"`
	Ms      int64  `json:"ms"`
	Connect int64  `json:"connect_ms"`
	ExitIP  string `json:"exit_ip,omitempty"`
	Loc     string `json:"loc,omitempty"`
	Error   string `json:"error,omitempty"`
	Host    string `json:"host,omitempty"`
	Country string `json:"country,omitempty"`
	Name    string `json:"name,omitempty"`
	Proto   string `json:"proto,omitempty"`
	Config  string `json:"config,omitempty"`
}

func httpTrace(ctx context.Context, d *tunnelDNS) (int64, string, string, error) {
	t0 := time.Now()
	c, err := d.dial(ctx, "tcp", "www.cloudflare.com:80")
	if err != nil {
		return 0, "", "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nUser-Agent: curl/8.5\r\nConnection: close\r\n\r\n")
	body, err := io.ReadAll(c)
	if err != nil && len(body) == 0 {
		return 0, "", "", err
	}
	ms := time.Since(t0).Milliseconds()
	var ip, loc string
	for _, l := range strings.Split(string(body), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "ip=") {
			ip = l[3:]
		}
		if strings.HasPrefix(l, "loc=") {
			loc = l[4:]
		}
	}
	if ip == "" {
		if os.Getenv("NILVPN_DEBUG") != "" {
			fmt.Fprintf(os.Stderr, "trace body: %q\n", body)
		}
		return ms, "", "", errors.New("no trace answer")
	}
	return ms, ip, loc, nil
}

func probeOnce(ctx context.Context, o opts, ovpn []byte) probeResult {
	t0 := time.Now()
	s, err := start(ctx, o, ovpn)
	if err != nil {
		return probeResult{Error: shortErr(err)}
	}
	defer s.Close()
	connect := time.Since(t0).Milliseconds()
	d := newDNS(s, o.dns)
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	best := int64(-1)
	var ip, loc string
	var lastErr error
	for i := 0; i < 2; i++ {
		ms, a, l, err := httpTrace(pctx, d)
		if err != nil {
			lastErr = err
			continue
		}
		ip, loc = a, l
		if best < 0 || ms < best {
			best = ms
		}
	}
	if best < 0 {
		return probeResult{Connect: connect, Error: "tunnel up but no traffic: " + shortErr(lastErr)}
	}
	return probeResult{OK: true, Ms: best, Connect: connect, ExitIP: ip, Loc: loc}
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func probeCmd(o opts) int {
	ctx := sigCtx()
	r := probeOnce(ctx, o, nil)
	r.Proto = o.proto
	b, _ := json.Marshal(r)
	fmt.Println(string(b))
	if r.OK {
		return 0
	}
	return 1
}

// ---------- run ----------

func sigCtx() context.Context {
	ctx, _ := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	return ctx
}

func run(o opts) int {
	ctx := sigCtx()
	ln, err := net.Listen("tcp", o.socks)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "connecting %s ...\n", o.proto)
	s, err := start(ctx, o, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "connect failed:", err)
		return 1
	}
	defer s.Close()
	fmt.Fprintf(os.Stderr, "tunnel address %v\n", s.Addresses())
	d := newDNS(s, o.dns)
	fmt.Fprintf(os.Stderr, "nilvpn ready socks5://%s\n", ln.Addr())
	errc := make(chan error, 2)
	go func() { errc <- serveSOCKS(ctx, ln, d, o.socksUser, o.socksPass) }()
	go func() { errc <- s.Wait(ctx) }()
	select {
	case <-ctx.Done():
		return 0
	case err := <-errc:
		if err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "tunnel closed:", err)
			return 1
		}
	}
	return 0
}

// ---------- scan (VPN Gate CSV) ----------

type vgServer struct {
	host, ip, country, cc string
	score                 int64
	ovpn                  []byte
	ovpnProto             string
}

func readVPNGate(path string) ([]vgServer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "*") || strings.HasPrefix(l, "#") {
			continue
		}
		lines = append(lines, l)
	}
	r := csv.NewReader(strings.NewReader(strings.Join(lines, "\n")))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	recs, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	var out []vgServer
	for _, f := range recs {
		if len(f) < 15 {
			continue
		}
		sc, _ := strconv.ParseInt(f[2], 10, 64)
		cfg, _ := base64.StdEncoding.DecodeString(f[14])
		p := ""
		for _, l := range strings.Split(string(cfg), "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "proto ") {
				p = strings.TrimSpace(l[6:])
			}
		}
		out = append(out, vgServer{host: f[0], ip: f[1], score: sc, country: f[5], cc: f[6], ovpn: cfg, ovpnProto: p})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].score > out[j].score })
	return out, nil
}

func scan(o opts, path string, limit, conc int, countries string) int {
	ctx := sigCtx()
	servers, err := readVPNGate(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "csv:", err)
		return 1
	}
	want := map[string]bool{}
	for _, c := range strings.Split(strings.ToUpper(countries), ",") {
		if c = strings.TrimSpace(c); c != "" {
			want[c] = true
		}
	}
	var list []vgServer
	for _, s := range servers {
		if len(want) > 0 && !want[s.cc] {
			continue
		}
		if o.proto == "openvpn" && len(s.ovpn) == 0 {
			continue
		}
		list = append(list, s)
		if len(list) >= limit {
			break
		}
	}
	fmt.Fprintf(os.Stderr, "scanning %d servers (%s)\n", len(list), o.proto)
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, s := range list {
		s := s
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			oo := o
			var r probeResult
			if o.proto == "l2tp" {
				oo.server = s.ip
				r = probeOnce(ctx, oo, nil)
			} else {
				r = probeOnce(ctx, oo, s.ovpn)
				if r.OK {
					r.Config = base64.StdEncoding.EncodeToString(s.ovpn)
				}
			}
			r.Host, r.Country, r.Name, r.Proto = s.ip, s.cc, s.host, o.proto
			if o.proto == "openvpn" {
				r.Proto = "openvpn-" + s.ovpnProto
			}
			b, _ := json.Marshal(r)
			mu.Lock()
			fmt.Println(string(b))
			mu.Unlock()
		}()
	}
	wg.Wait()
	return 0
}

// setBootstrap makes the host resolver usable on Android, where /etc/resolv.conf
// does not exist and a CGO-free Go binary cannot ask the system resolver.
func setBootstrap(list string) {
	var servers []string
	for _, v := range strings.Split(list, ",") {
		if v = strings.TrimSpace(v); v != "" {
			if !strings.Contains(v, ":") || strings.Count(v, ":") > 1 && !strings.HasPrefix(v, "[") {
				v = net.JoinHostPort(v, "53")
			}
			servers = append(servers, v)
		}
	}
	if len(servers) == 0 {
		if _, err := os.Stat("/etc/resolv.conf"); err == nil {
			return
		}
		servers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	var i int
	var mu sync.Mutex
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		mu.Lock()
		s := servers[i%len(servers)]
		i++
		mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, network, s)
	}}
}

// ---------- upstream SOCKS5 client (for chains) ----------

func socksSplit(up string) (addr, user, pass string) {
	addr = up
	if i := strings.LastIndex(up, "@"); i >= 0 {
		addr = up[i+1:]
		cred := up[:i]
		if j := strings.Index(cred, ":"); j >= 0 {
			user, pass = cred[:j], cred[j+1:]
		} else {
			user = cred
		}
	}
	return
}

func socksHandshake(c net.Conn, user, pass string) error {
	methods := []byte{5, 1, 0}
	if user != "" {
		methods = []byte{5, 2, 0, 2}
	}
	if _, err := c.Write(methods); err != nil {
		return err
	}
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil {
		return err
	}
	switch r[1] {
	case 0:
		return nil
	case 2:
		b := []byte{1, byte(len(user))}
		b = append(b, user...)
		b = append(b, byte(len(pass)))
		b = append(b, pass...)
		if _, err := c.Write(b); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, r); err != nil {
			return err
		}
		if r[1] != 0 {
			return errors.New("upstream socks: auth failed")
		}
		return nil
	}
	return errors.New("upstream socks: no acceptable auth method")
}

func socksAddr(address string) ([]byte, error) {
	host, ps, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(ps)
	if err != nil {
		return nil, err
	}
	var b []byte
	if ip, e := netip.ParseAddr(host); e == nil {
		if ip.Is4() {
			a := ip.As4()
			b = append([]byte{1}, a[:]...)
		} else {
			a := ip.As16()
			b = append([]byte{4}, a[:]...)
		}
	} else {
		b = append([]byte{3, byte(len(host))}, host...)
	}
	return append(b, byte(port>>8), byte(port)), nil
}

func socksReadReply(c net.Conn) (string, error) {
	h := make([]byte, 4)
	if _, err := io.ReadFull(c, h); err != nil {
		return "", err
	}
	if h[1] != 0 {
		return "", fmt.Errorf("upstream socks: request failed (code %d)", h[1])
	}
	var host string
	switch h[3] {
	case 1:
		a := make([]byte, 4)
		if _, err := io.ReadFull(c, a); err != nil {
			return "", err
		}
		host = net.IP(a).String()
	case 4:
		a := make([]byte, 16)
		if _, err := io.ReadFull(c, a); err != nil {
			return "", err
		}
		host = net.IP(a).String()
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return "", err
		}
		a := make([]byte, l[0])
		if _, err := io.ReadFull(c, a); err != nil {
			return "", err
		}
		host = string(a)
	default:
		return "", errors.New("upstream socks: bad reply")
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(c, p); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(p[0])<<8|int(p[1]))), nil
}

func socksDial(ctx context.Context, up, network, address string) (net.Conn, error) {
	addr, user, pass := socksSplit(up)
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("upstream socks %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	fail := func(e error) (net.Conn, error) { _ = c.Close(); return nil, e }
	if err := socksHandshake(c, user, pass); err != nil {
		return fail(err)
	}
	if strings.HasPrefix(network, "udp") {
		if _, err := c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return fail(err)
		}
		relay, err := socksReadReply(c)
		if err != nil {
			return fail(err)
		}
		rh, rp, _ := net.SplitHostPort(relay)
		if ip := net.ParseIP(rh); ip == nil || ip.IsUnspecified() {
			ah, _, _ := net.SplitHostPort(addr)
			relay = net.JoinHostPort(ah, rp)
		}
		uc, err := d.DialContext(ctx, "udp", relay)
		if err != nil {
			return fail(err)
		}
		hdr, err := socksAddr(address)
		if err != nil {
			_ = uc.Close()
			return fail(err)
		}
		_ = c.SetDeadline(time.Time{})
		sc := &socksUDPConn{Conn: uc, ctrl: c, hdr: append([]byte{0, 0, 0}, hdr...), remote: address}
		go func() { _, _ = io.Copy(io.Discard, c); _ = uc.Close() }()
		return sc, nil
	}
	req := []byte{5, 1, 0}
	a, err := socksAddr(address)
	if err != nil {
		return fail(err)
	}
	if _, err := c.Write(append(req, a...)); err != nil {
		return fail(err)
	}
	if _, err := socksReadReply(c); err != nil {
		return fail(err)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

type socksUDPConn struct {
	net.Conn
	ctrl   net.Conn
	hdr    []byte
	remote string
}

func (s *socksUDPConn) Write(b []byte) (int, error) {
	pkt := make([]byte, 0, len(s.hdr)+len(b))
	pkt = append(append(pkt, s.hdr...), b...)
	if _, err := s.Conn.Write(pkt); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (s *socksUDPConn) Read(b []byte) (int, error) {
	buf := make([]byte, 65535)
	for {
		n, err := s.Conn.Read(buf)
		if err != nil {
			return 0, err
		}
		if n < 4 || buf[2] != 0 {
			continue
		}
		off := 4
		switch buf[3] {
		case 1:
			off += 4
		case 4:
			off += 16
		case 3:
			if n < 5 {
				continue
			}
			off += 1 + int(buf[4])
		default:
			continue
		}
		off += 2
		if off > n {
			continue
		}
		return copy(b, buf[off:n]), nil
	}
}

func (s *socksUDPConn) Close() error {
	_ = s.ctrl.Close()
	return s.Conn.Close()
}

// prepOvpn makes common real-world .ovpn files acceptable to govpn: it maps
// "udp-client"/"tcp-server" style transport names, and takes the credentials
// out of an inline <auth-user-pass> block (govpn ignores it on purpose).
func prepOvpn(b []byte) ([]byte, string, string) {
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	var out []string
	var user, pass string
	inAuth := false
	var auth []string
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if strings.EqualFold(t, "<auth-user-pass>") {
			inAuth = true
			continue
		}
		if inAuth {
			if strings.EqualFold(t, "</auth-user-pass>") {
				inAuth = false
				out = append(out, "auth-user-pass")
				continue
			}
			if t != "" {
				auth = append(auth, t)
			}
			continue
		}
		f := strings.Fields(t)
		if len(f) > 0 && (f[0] == "proto" || f[0] == "remote") {
			for i := 1; i < len(f); i++ {
				switch strings.ToLower(f[i]) {
				case "udp-client", "udp4-client", "udp6-client":
					f[i] = "udp"
				case "tcp-client", "tcp4-client", "tcp6-client":
					f[i] = "tcp"
				}
			}
			line = strings.Join(f, " ")
		}
		out = append(out, line)
	}
	if len(auth) > 0 {
		user = auth[0]
	}
	if len(auth) > 1 {
		pass = auth[1]
	}
	return []byte(strings.Join(out, "\n")), user, pass
}
