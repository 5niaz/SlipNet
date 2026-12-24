# Nilmah net – Changelog / تغییرات

Nilmah net is a modified build of [SlipNet](https://github.com/anonvector/SlipNet) (AGPL-3.0).
APKs: see [Releases](https://github.com/5niaz/SlipNet/releases). Older releases are kept.

---

## v2.5.6-bridge-scanner-37 — Tor IPv6 fix, Tor exit country, Psiphon country fix

**فارسی**
- رفع «Tor وصل می‌شود ولی دیتا رد نمی‌شود» وقتی IPv6 روی Through tunnel یا Prefer IPv6 بود: Tor (پروفایل یا لایه آخر زنجیره) حالا همیشه فقط IPv4 است و IPv6 فوراً رد می‌شود.
- بعد از اتصال Tor یک تست واقعی (سایت + DNS) انجام می‌شود؛ اگر دیتا رد نشود خطای واضح می‌دهد به‌جای Connected.
- انتخاب کشور خروجی برای Tor (Auto یا چند کشور) با ExitNodes/StrictNodes؛ فایل GeoIP تور به بیلد full اضافه شد (~۲.۸ مگابایت).
- رفع انتخاب کشور سایفون (تغییر نام خودکار پروفایل منطقه را پاک می‌کرد). همین مشکل برای وارد کردن فایل ‎.ovpn‎ هم رفع شد.

**English**
- TorSocksBridge/Ipv6Policy: IPv4-only for Tor, empty AAAA, refuse IPv6 CONNECT. TorStreamCheck post-bootstrap. TorExitCountries + profile field (DB 46, export v32). V2rayNodeEditor single update. Not device-tested.

## v2.5.6-bridge-scanner-36 — OpenVPN fixes

**فارسی**
- خطای واقعی OpenVPN/L2TP حالا کنار پیام کوتاه نشان داده و لاگ می‌شود (قبلاً همه به «TLS handshake error» تبدیل می‌شد). «DNS tunnel timed out» برای OpenVPN به «Connection timed out» تغییر کرد.
- UDP: بسته اول هر ۲ ثانیه دوباره فرستاده می‌شود. ارسال مجدد بسته‌های handshake با فاصله ۱/۲/۴/۸ ثانیه تا حدود ۶۰ ثانیه (قبلاً ۷ ثانیه).
- بررسی گواهی سرور مثل OpenVPN اصلی: شرط server-use فقط با remote-cert-tls؛ CAهای قدیمی و امضای SHA1/MD5 پذیرفته می‌شوند. TLS 1.0+ و کلیدهای RSA زیر ۱۰۲۴ برای سرورهای قدیمی فعال شد.

**English**
- VpnConnectionManager: raw error logged and appended to hints. govpn patch: UDP ClientEndpointResend, exponential retransmit (~60s), relaxed cert verification fallback. nilvpn: TLS min 1.0, GODEBUG rsa1024min=0 (tlsrsakex/tls3des removed in Go 1.27). Sandbox: VPN Gate 10→14 of 36 (AUTH_FAILED noise). Not device-tested.

## v2.5.6-bridge-scanner-34 — Routing & DNS settings

**فارسی**
- بخش جدید «Routing & DNS» در تنظیمات (برای V2Ray/Xray، sing-box، Clash و لایه آخر زنجیره): Sniffing، Fake DNS، DNS محلی + پورت (پیش‌فرض 10853)، Domain strategy (AsIs/IPIfNonMatch/IPOnDemand)، قوانین آماده (Global، Bypass LAN، Bypass Iran، هر دو)، مسدودسازی تبلیغات، قوانین سفارشی Proxy/Direct/Block (domain:, full:, keyword:, regexp:, geosite:, geoip:, IP/CIDR).
- IPv6 حالت سوم «Prefer IPv6». «Remote DNS» = VPN DNS؛ Listen Address = اجازه اتصال از LAN؛ Split tunneling = Per-app proxy.
- پیش‌فرض‌ها دقیقاً مثل قبل؛ پورت DNS محلی در بررسی تداخل پورت‌ها؛ قانون نامعتبر اتصال را خراب نمی‌کند.

**English**
- domain/model/RoutingOptions.kt; Xray sniffing/fakedns/dns-in/routing rules; mihomo rules+sniffer; sing-box route rules+fakeip. Defaults produce byte-identical configs. Not device-tested.

## v2.5.6-bridge-scanner-33 — IPv6 setting

**فارسی**
- گزینه جدید «IPv6» در تنظیمات ← شبکه: «مسدود» (پیش‌فرض) یا «عبور از تونل».
- مسدود: IPv6 واقعاً مسدود می‌شود و برنامه‌ها فوراً به IPv4 برمی‌گردند (بدون نشت و بدون انتظار).
- عبور از تونل: ترافیک IPv6 و جواب‌های AAAA از پراکسی/تونل رد می‌شوند (Xray، mihomo، sing-box، SSH، Tor، DoH و ...). IPv4 همچنان اولویت دارد.
- پورت جدیدی اضافه نشده؛ جدول سازگاری زنجیره (841 جفت) بدون خطا.

**English**
- Settings → Network → IPv6: Block (default) / Through tunnel (pref ipv6_mode). hev-socks5-tunnel answers IPv6 with ICMPv6 unreachable in Block mode (nativeSetRejectIpv6); tunnel/Ipv6Policy.kt shared by DNS answers and SSH/DNSTT/Slipstream/Naive/DoH bridges. IPv6 capture always on except DoH mode. Not device-tested.

## v2.5.6-bridge-scanner-32 — second review: ports, chain compatibility, settings combos

**فارسی**
- پورت‌ها: پورت‌های داخلی Tor حالا آزاد و پویا انتخاب می‌شوند و فقط روی 127.0.0.1 گوش می‌دهند (قبلاً در حالت LAN بی‌رمز باز بودند). پورت HTTP نمی‌تواند روی پورت‌های رزرو شده (پورت پراکسی تا +5) بیفتد؛ پورت پراکسی باید 1024 تا 65530 باشد.
- زنجیره: «X ← SOCKS5» قبلاً لایه X را دور می‌زد؛ درست شد. Tor یا DoH وسط زنجیره با احراز هویت روشن کار نمی‌کرد؛ درست شد. زنجیره‌ای که با SSH/SOCKS5 تمام شود حالا رمز پراکسی محلی را اعمال می‌کند.
- جدول سازگاری کامل (841 جفت) در اعتبارسنجی زنجیره: L2TP، Snowflake داخلی، Naive، VayDNS فقط لایه اول؛ OpenVPN-UDP و پروتکل‌های فقط-UDP (حتی داخل Clash/sing-box) بعد از لایه‌های TCP رد می‌شوند، با پیام واضح.
- DNS پروفایل‌های V2Ray/sing-box/Clash دیگر به DNS اپراتور نمی‌رود؛ sing-box پاسخ DNS را از طریق TCP و پراکسی می‌دهد.
- Psiphon بعد از توقف Aether باقی نمی‌ماند.
- «مسدود کردن IPv6» حالا واقعاً اعمال می‌شود (جلوگیری از نشت IPv6). Split tunneling با فهرست خالی دیگر حلقه نمی‌سازد.

**English**
- New domain/model/PortPlan.kt (reserved proxyPort..+5, HTTP port check in Settings and at connect), tunnel/ProcTree.kt (child-process kill for Aether/Psiphon). Tor SOCKS/PT ports free-allocated on 127.0.0.1. Socks5ProxyInstance.upstreamProxy for chained SOCKS5. enforceLocalAuth/bridgeHostOverride for Tor/DoH middle layers. ChainValidation matrix (841 pairs, tested). v2rayTunDns(); SingBoxConfig DNS hijack over TCP. IPv6 block via ::/0 route. Not device-tested; Android files first compiled in CI.

## v2.5.6-bridge-scanner-31 — full review: chains, auth, UDP, DNS, Tor

**فارسی**
- با «احراز هویت پراکسی» روشن، پروفایل‌های V2Ray (Xray) وصل می‌شدند ولی دیتا رد نمی‌شد؛ درست شد و ورودی SOCKS خود Xray هم حالا رمز دارد.
- زنجیره SOCKS5 ← V2Ray وصل نمی‌شد؛ درست شد.
- UDP (QUIC، تماس صوتی، بازی) برای V2Ray/sing-box/Clash دیگر بسته نمی‌شود.
- با عوض شدن وای‌فای/دیتا، اتصال V2Ray و SOCKS5 تکی دیگر قطع نمی‌شود.
- بعد از قطعی یا ری‌استارت، زنجیره کامل دوباره وصل می‌شود (نه فقط لایه اول). سلامت همه لایه‌ها چک می‌شود. رابط VPN قبلی بسته می‌شود.
- زنجیره‌هایی که پروتکل فقط-UDP (Hysteria2، WireGuard، MASQUE h3، mKCP، QUIC) را بعد از Tor/SSH/SOCKS5 می‌گذارند با پیام واضح رد می‌شوند.
- DNS در SOCKS5 و Tor: اگر پراکسی پورت 53 را ببندد (دلیل کار نکردن مرورگر)، خودکار DNS-over-HTTPS روی 443 استفاده می‌شود.
- Psiphon در حالت VPN: DNS از طریق TCP. DNS پروفایل V2Ray تکی از طریق TCP.
- Tor: بعد از بوت، یک درخواست واقعی تست می‌شود (در لاگ)؛ NumEntryGuards 1 حذف شد؛ پل‌های سفارشی snowflake حالا کار می‌کنند.
- قبل از اتصال، پروسه‌های باقی‌مانده بسته می‌شوند (خطای «پورت در حال استفاده»).

**English**
- Audit fixes: Xray socks inbound auth when proxy auth is on; SOCKS5->V2Ray chain creds only for DNS-tunnel predecessors; no UDP reject for V2Ray family (chain uses last layer's mode); network-change restart for single V2Ray/SOCKS5; chain id persisted for reconnect; all-layer chain health; chain VPN type from last layer; old TUN closed; stopAllTunnelProcesses before connect; ChainValidation rejects UDP-only transports after non-V2Ray layers; Psiphon fronted by Socks5ProxyInstance for TCP DNS; Xray single-profile DNS via TCP.
- tunnel/DnsFallback.kt: DNS-over-TCP/53, falls back to DoH (RFC 8484) on 443 via the same proxy (sandbox: proxy blocking port 53 -> DoH answers).
- Tor: verifyTorStreams after bootstrap, NumEntryGuards removed, custom snowflake bridge lines start the Snowflake PT. Sandbox: user's obfs4+webtunnel bridges bootstrap 100% and pass HTTP via TorSocksBridge.
- Not device-tested; VPN service changes first compiled in CI.

## v2.5.6-bridge-scanner-30 — sing-box core

**فارسی**
- هسته رسمی sing-box نسخه 1.14.9 (SagerNet، GPL-3.0) اضافه شد: کاشی «sing-box» در منوی افزودن و پروتکل «sing-box» در ویرایشگر.
- ورودی: کانفیگ JSON سینگ‌باکس (یا فقط outbounds)، لینک‌های vless، vmess، trojan، ss، hysteria2، hysteria، tuic، anytls، socks، http، سابسکریپشن base64 یا لینک سابسکریپشن.
- چند سرور در یک پروفایل: «Auto» سریع‌ترین را انتخاب می‌کند یا یکی را دستی انتخاب کن؛ دکمه تست همه.
- قابل استفاده در زنجیره در هر لایه (از طریق SOCKS لایه قبلی، شامل tuic و hysteria2 با UDP).
- لینک‌های tuic://، anytls:// و hysteria:// هنگام وارد کردن خودکار پروفایل sing-box می‌شوند.

**English**
- tunnel/singbox/{SingBoxConfig,SingBox}.kt: V2rayNode protocol "singbox", options JSON in customJson; libsingbox.so from official android tarballs (sha256 checked). Generated config: mixed inbound, urltest group, clash_api for delays, chain via socks detour. Sandbox: vless ws/reality, trojan grpc, ss2022, hy2, tuic, anytls, vmess httpupgrade all 204; chained tuic/hy2/reality/anytls through SOCKS all 204. Xray ws "?ed=" early data is dropped.

## v2.5.6-bridge-scanner-29 — real-world .ovpn files, exit flag and IP

**فارسی**
- فایل‌های ‎.ovpn‎ با `udp-client` / `tcp-client` در خط remote (مثل کانفیگ‌های تلگرامی CyberGhost) حالا باز می‌شوند. نام کاربری/رمز داخل بلوک `<auth-user-pass>` خوانده می‌شود و `<cert>` بدون `<key>` نادیده گرفته می‌شود.
- دکمه تست OpenVPN/L2TP پینگ، پرچم کشور و IP خروجی را نشان می‌دهد.
- وقتی وصل هستی و روی کانفیگ وصل‌شده می‌زنی، کنار پینگ، پرچم و IP خروجی هم نشان داده می‌شود (برای همه پروتکل‌ها).

**English**
- nilvpn prepOvpn: maps udp-client/tcp-client transport names, reads inline <auth-user-pass>, drops <cert> without <key>. Sandbox: the user's CyberGhost DE file connected, exit 158.173.155.37 (DE), 323 ms.
- ProxyDelay.flag/exitLabel/exitViaSocks (Cloudflare /cdn-cgi/trace via SOCKS5); pingConnected toast and editor test (XrayBridge.lastTestInfo) show flag + exit IP.

## v2.5.6-bridge-scanner-28 — OpenVPN as a later chain layer

**فارسی**
- OpenVPN حالا می‌تواند لایه دوم (یا بعدی) زنجیره باشد، مثلاً boxdXray → OpenVPN: اتصال OpenVPN از داخل لایه قبلی (SOCKS5) برقرار می‌شود. نوع TCP روی سندباکس پشت Xray تست شد؛ UDP از طریق UDP ASSOCIATE رد می‌شود.
- L2TP/IPsec همچنان فقط لایه اول (IPsec به UDP مستقیم 500/4500 نیاز دارد) و پیام خطای واضح می‌دهد.

**English**
- nilvpn -upstream [user:pass@]host:port: OpenVPN transport dialed through the previous chain layer's SOCKS5 (CONNECT for TCP, UDP ASSOCIATE for UDP). govpn patched in CI (tools/nilvpn/govpn-dialer.patch adds openvpn.Config.Dial).
- XrayBridge.startGoVpn passes the chain upstream; GoVpn.Instance.start(upstream). L2TP behind a layer is refused with a clear message.
- Sandbox: two VPN Gate OpenVPN-TCP servers connected through a local Xray SOCKS inbound (exit JP).

## v2.5.6-bridge-scanner-27 — OpenVPN, L2TP/IPsec and VPN Gate scanner

**فارسی**
- پروتکل جدید OpenVPN: فایل ‎.ovpn‎ را ایمپورت یا پیست کن (با <ca>/<cert>/<key>/tls-auth/tls-crypt داخل فایل)، نام کاربری و رمز اختیاری. بدون روت و کنار VPN خود برنامه کار می‌کند.
- پروتکل جدید L2TP/IPsec (کلید PSK، نام کاربری، رمز)؛ روی اندروید ۱۲ به بالا هم که L2TP سیستم حذف شده کار می‌کند. L2TP بدون IPsec پشتیبانی نمی‌شود.
- اسکنر کانفیگ برای هر دو: لیست عمومی سرورهای VPN Gate دانلود می‌شود (اگر سایت فیلتر بود از طریق پروفایلی که وصل است)، به هر سرور واقعاً وصل می‌شود و یک صفحه از داخلش باز می‌کند؛ سالم‌ها با پینگ و IP خروج نشان داده می‌شوند و با یک لمس در پروفایل می‌نشینند. فیلتر کشور و تعداد سرور.
- فایل ‎.ovpn‎ از دکمه ایمپورت صفحه اصلی هم وارد می‌شود. پینگ صفحه اصلی برای این دو پروتکل تست واقعی است.
- فعلاً OpenVPN/L2TP فقط لایه اول زنجیره می‌تواند باشد.

**English**
- New core libnilvpn.so: tools/nilvpn/main.go built in CI on govpn (bclswl0827/govpn, MIT, pinned a1ba812), pure-Go userspace OpenVPN and L2TP/IPsec (IKEv1 PSK, NAT-T, L2TPv2, PPP MS-CHAPv2) on a gVisor stack, served as local SOCKS5 with CONNECT + UDP ASSOCIATE; DNS resolved inside the tunnel (UDP, TCP fallback); -bootstrap-dns for the server name on Android. Subcommands run / probe / scan. arm64 = GOOS=android, armv7 and x86_64 = static linux builds. License in assets/licenses/govpn.
- V2rayNode protocols "openvpn" and "l2tp" (tunnel/govpn/GoVpnConfig.kt pure + GoVpn.kt runtime); XrayBridge.startGoVpn, testConfig = probe; Add tiles OpenVPN and L2TP; editor GoVpnSection with .ovpn file import and VPN Gate scanner (GoVpn.downloadList direct then via the app's SOCKS port; GoVpn.scan). ConfigImporter imports .ovpn files. Main-screen ping = real probe. Export full config gives the .ovpn.
- Sandbox: VPN Gate OpenVPN (TCP) 9 of 12 and L2TP/IPsec 11 of 12 working (exit JP, 270 to 900 ms); SOCKS UDP DNS through L2TP OK.
- Not chainable behind another layer yet (first layer only).

## v2.5.6-bridge-scanner-26 — Psiphon, NaiveProxy removed, tap-to-ping

**فارسی**
- NaiveProxy کامل حذف شد (از منوی افزودن، ایمپورت و زنجیره؛ پروفایل‌های قدیمی فقط با برچسب removed می‌مانند و libnaive.so در APK نیست).
- پروتکل جدید Psiphon با انتخاب کشور خروج (۲۶ کشور + بهترین)، حالت Auto / CDN / Direct و دکمه تست که کشور و IP خروج را نشان می‌دهد. هسته: psiphon-tunnel-core از همان ریلیز Aether.
- وقتی وصل هستی، با لمس کانفیگ وصل‌شده پینگ واقعی از داخل تونل (HTTP از طریق پروکسی محلی) نشان داده می‌شود.

**English**
- NaiveProxy removed: NAIVE/NAIVE_SSH in REMOVED_TUNNEL_TYPES, INCLUDE_NAIVE=false, libnaive.so excluded from packaging (file kept in repo).
- Psiphon: Aether protocol "psiphon" (aether --psiphon-only, --psiphon-region, --psiphon-mode, per-instance --psiphon-dir, DNSResolverAlternateServers from device DNS + 1.1.1.1/8.8.8.8/9.9.9.9). libpsiphon.so from Aether v2.4.0 android archives (pt/psiphon-tunnel-core), licenses in assets/licenses/psiphon. Add tile "Psiphon", editor PsiphonSection, aether://psiphon@auto?region=DE links. Sandbox: DE/NL/FR exits OK.
- Tap the connected profile: real delay via the local SOCKS5 proxy (cp.cloudflare.com/generate_204, best of 2), shown on the card and as a toast.

## v2.5.6-bridge-scanner-25 — new Clash proxy list

**فارسی**
- نمایش کانفیگ‌های Clash کاملاً عوض شد: لیست حالا مستقیم از خود ساب/فایل خوانده می‌شود (YAML، لینک‌ها، بیس۶۴، ssr، vmess) و دیگر به بالا آمدن هسته وابسته نیست. کارت «Proxies (N)» با Auto و همه پروکسی‌ها (نام، نوع، سرور)، جستجو و انتخاب با یک لمس.
- علت اصلی خالی ماندن لیست ساب پیدا شد: mihomo اگر حتی یک کانفیگ ساب خراب باشد (مثلاً کلید Reality نامعتبر) کل ساب را رد می‌کند. حالا کانفیگ خراب خودکار کنار گذاشته می‌شود و بقیه کار می‌کنند (در تست، اتصال و پینگ)؛ اسم کنارگذاشته‌ها نشان داده می‌شود.
- دانلود ساب: اگر جواب پنل پروکسی نداشت با User-Agent دیگر (v2rayNG، ClashForAndroid) دوباره امتحان می‌شود و حجم، قالب و تعداد نشان داده می‌شود.

**English**
- Clash proxy list rewritten: parsed locally from the source (YAML block/flow, share links, base64, ssr, vmess), names identical to mihomo's (uniqueName, PathUnescape); "Proxies (N)" card with Auto + radio rows, search, delays/speeds merged after tests.
- Root cause of empty subscription lists: mihomo rejects the whole provider when one proxy is invalid ("proxy N error"). Clash.Instance.start now drops that proxy (ClashConfig.dropProxy) and restarts, up to 40 times; skipped proxies are reported.
- Subscription download retries with other User-Agents when the answer has no proxies; shows size, format and count.

## v2.5.6-bridge-scanner-24 — Clash server picker, real ping

**فارسی**
- «No target» خطای اتصال نبود؛ دکمه پینگ صفحه اصلی برای Clash/WireGuard هدفی نداشت. حالا پینگ این پروفایل‌ها یک درخواست واقعی از داخل هسته است و بهترین تأخیر یا «No working proxy» را نشان می‌دهد.
- در Clash یک لیست کشویی «Server» همیشه بالای تنظیمات هست (Auto یا هر پروکسی)، به‌همراه پیام «Loading proxy list…».

**English**
- Main-screen ping for Clash/WireGuard profiles now runs a real test through mihomo (best delay / "No working proxy") instead of "No target".
- Clash editor: always-visible "Server" dropdown (Auto or any proxy) once the list loads; loading hint; clearer list errors.

## v2.5.6-bridge-scanner-23 — Clash/WireGuard on Android fix

**فارسی**
- علت اصلی خرابی Clash و WireGuard روی گوشی پیدا شد: اندروید اتصال HTTP ساده به 127.0.0.1 (کنترلر mihomo) را می‌بست، پس تست، اسکن و اتصال همیشه خطا می‌داد. حالا مجاز است (لینک سابسکرایب http هم کار می‌کند).
- پیام خطا وقتی هسته بالا می‌آید ولی جواب نمی‌دهد واضح‌تر شد.

**English**
- Root cause of Clash/WireGuard failures on device: Android blocked cleartext HTTP to the local mihomo controller (127.0.0.1). Added network_security_config permitting cleartext (also allows http:// subscriptions).
- Clearer error when the core runs but its controller does not answer.

## v2.5.6-bridge-scanner-22 — Clash proxy list

**فارسی**
- لیست پروکسی‌های Clash حالا بدون تست نشان داده می‌شود: بعد از وارد کردن لینک سابسکرایب، خودکار دانلود می‌شود و لیست با نام و نوع هر پروکسی می‌آید (بیس۶۴، YAML و لینک‌ها؛ با خود mihomo خوانده می‌شود).
- در حالت «Select one» یک لیست کشویی از نام پروکسی‌ها هست؛ پروکسی انتخاب‌شده با ✓ مشخص است.

**English**
- Clash proxy list shows without testing: a subscription URL is downloaded automatically and mihomo's own parse lists every proxy (name + type).
- "Select one" mode has a dropdown of proxy names; the chosen proxy is marked ✓. Untested proxies show "—".

## v2.5.6-bridge-scanner-21 — Clash/WireGuard fix

**فارسی**
- رفع خطای «Parse config error: yaml: … unknown escape character» روی گوشی: اندروید `/` را در JSON به شکل `\/` می‌نویسد که در YAML معتبر نیست؛ حالا قبل از اجرای mihomo درست می‌شود. این خطا همه پروفایل‌های Clash و WireGuard (اتصال، تست و اسکن) را از کار می‌انداخت.
- وایرگارد حالا پروتکل جدا دارد: در لیست Protocol گزینه «WireGuard / AmneziaWG»؛ دیگر «Clash (mihomo)» نشان داده نمی‌شود.

**English**
- Fix mihomo YAML parse error on Android ("unknown escape character"): Android org.json escapes `/` as `\/`; generated config and provider files are unescaped before writing. Affected every Clash/WireGuard connect, test and scan in -19/-20.
- WireGuard shows as its own protocol "WireGuard / AmneziaWG" in the editor (mihomo core underneath); the old Xray WireGuard only appears for existing profiles of that type.

## v2.5.6-bridge-scanner-20 — Clash & WireGuard scanners, import from file

**فارسی**
- **اسکنر Endpoint وایرگارد / AmneziaWG**: داخل پروفایل وایرگارد، بخش «Endpoint scanner». برای کانفیگ WARP رنج‌ها و پورت‌های Cloudflare WARP را اسکن می‌کند؛ برای سرور خودتان IP / رنج (مثلاً `x.x.x.0/24` یا `x.x.x.1-50`) و پورت (مثلاً `51820` یا `854-1000`) بدهید. هر Endpoint با هندشیک واقعی وایرگارد و یک درخواست وب تست می‌شود، بهترین‌ها دوباره تأیید می‌شوند و با یک لمس جایگزین Endpoint کانفیگ می‌شوند.
- **تست کلش**: «Test all proxies» حالا تاخیر هر سرور را از طریق هسته mihomo می‌گیرد، «Speed test top 5» سرعت دانلود واقعی ۵ سرور برتر را می‌سنجد و «Keep working only» فقط سرورهای سالم را نگه می‌دارد.
- **ایمپورت از فایل**: در پنجره Import دکمه «File (.conf/.yaml)»؛ چند فایل را با هم می‌شود انتخاب کرد (هر فایل `.conf` یک پروفایل وایرگارد با اسم همان فایل، فایل‌های YAML کلش، لیست لینک‌ها یا خروجی Nilmah net).

**English**
- WireGuard / AmneziaWG endpoint scanner (WARP ranges and ports, or your own IPs/CIDRs/ranges and ports): real handshake + HTTP per endpoint through mihomo, 4 at a time (one key keeps one live session), top 10 re-checked one by one; tap to set the endpoint.
- Clash: per-proxy healthcheck via the provider endpoint, download speed test for the top 5 (a local listener pinned to each proxy), keep-working-only filter.
- Import: pick one or several files (.conf, .yaml, link lists, exports); Clash/WireGuard profiles are named after the file.
- Sandbox: WARP endpoint scan found working endpoints; speed test through pinned listeners worked (ss and vless-ws local servers). Not device-tested.

## v2.5.6-bridge-scanner-19 — Clash (mihomo) + WireGuard/AmneziaWG; DNS tunnels removed

**فارسی**
- **حذف شد:** Slipstream، DNSTT، NoizDNS، VayDNS و Soar (و نسخه‌های + SSH آن‌ها) از منوی افزودن، ایمپورت، زنجیره‌ها و اتصال. پروفایل‌های قدیمی این نوع‌ها با برچسب «Removed» نمایش داده می‌شوند و فقط قابل حذف‌اند.
- **اضافه شد: Clash** با هسته mihomo (Clash.Meta) نسخه 1.19.34: کانفیگ YAML کلش، لینک‌ها (vless، vmess، trojan، ss، ssr، hysteria، hysteria2، tuic، wireguard، anytls، …)، سابسکریپشن base64 یا لینک سابسکریپشن کلش (هر بار هنگام اتصال به‌روز می‌شود). انتخاب پروکسی: خودکار (سریع‌ترین)، Fallback، Load balance یا یک پروکسی مشخص، با فیلتر اسم. دکمه «Test all proxies» همه را واقعاً تست می‌کند و تاخیر هر کدام را نشان می‌دهد.
- **اضافه شد: WireGuard و AmneziaWG**: فایل `.conf` را Paste یا باز کنید (پارامترهای Jc، Jmin، Jmax، S1 تا S4، H1 تا H4، I1 تا I5 پشتیبانی می‌شوند). چند Peer هم پشتیبانی می‌شود.
- Clash و WireGuard در زنجیره‌ها در هر لایه قابل استفاده‌اند (از طریق dialer-proxy).

**English**
- Removed Slipstream, DNSTT, NoizDNS, VayDNS, Soar (+SSH variants) from the UI, import, chains and connect. Old profiles show "Removed".
- Added Clash profiles on the mihomo core v1.19.34 (GPL-3.0, bundled unmodified as libmihomo.so): Clash YAML, share links, base64 or Clash subscription URLs (refreshed on connect), auto/fallback/load-balance/select, name filter, test all proxies.
- Added WireGuard / AmneziaWG .conf import on the same core. Chainable at any layer.
- Sandbox tests (mihomo linux-arm64, same generated config): Clash YAML, links, base64, select, chain via SOCKS upstream, WireGuard (Cloudflare WARP) and AmneziaWG params: all HTTP 204.

## v2.5.6-bridge-scanner-18 — Backup & restore

**فارسی**
- **بکاپ و ریستور** در تنظیمات (بخش «Backup & restore»): همه پروفایل‌ها و زنجیره‌ها، همه تنظیمات، آمار مصرف دیتا و کلیدهای WARP (MASQUE / Aether) در یک فایل `.nmbk`. رمز اختیاری با AES-256-GCM.
- ریستور: فایل بررسی می‌شود (تعداد پروفایل و زنجیره و تاریخ نمایش داده می‌شود)، بعد برنامه بسته و دوباره باز می‌شود و داده‌ها قبل از باز شدن دیتابیس جایگزین می‌شوند. بکاپ نسخه جدیدتر روی برنامه قدیمی‌تر ریستور نمی‌شود.
- شامل همه امکانات نسخه 17 (جستجوگر SOCKS5 و DoH، مصرف دیتا).

**English**
- Backup & restore in Settings: profiles, chains, all settings, data usage and WARP identities in one `.nmbk` file, optional AES-256-GCM password. Restore is validated, staged and applied at the next start before Room/DataStore open; the app restarts itself. Newer-schema backups are refused.

## v2.5.6-bridge-scanner-17 — SOCKS5 / DoH finder + data usage

**فارسی**
- **جستجوگر SOCKS5**: در پروفایل SOCKS5 دکمه «Find SOCKS5 proxies (search + test)» اضافه شد. لیست‌های عمومی (monosans، TheSpeedX، hookzof، proxifly، vakhov، با mirror در jsDelivr) دانلود می‌شوند و هر پراکسی با یک درخواست واقعی HTTPS به Cloudflare از داخل خودش تست می‌شود. گواهی TLS بررسی می‌شود، پس پراکسی‌ای که ترافیک را دستکاری کند رد می‌شود. نتیجه: پینگ، IP و کشور خروجی. با «Use» در پروفایل می‌نشیند. تنظیمات: حداکثر تعداد تست، توقف بعد از N سالم، حذف کشورها (پیش‌فرض IR).
- **جستجوگر DoH**: در بخش انتخاب سرور DoH (پروفایل DoH، DNSTT با انتقال DoH، و DNS سراسری) دکمه «Find DoH servers online» اضافه شد. سرورها از لیست DNSCrypt (`sdns://`) و ویکی curl جمع می‌شوند و هرکدام با کوئری واقعی RFC 8484 و یک تست فیلترینگ (جواب جعلی مثل 10.10.34.x برای سایت مسدود) بررسی می‌شوند. «Use» یا «Add all to list».
- **مصرف دیتا**: آیکون و گزینه «Data usage» در صفحه اصلی: آپلود و دانلود این جلسه (زنده)، امروز، این ماه، کل، ۷ روز اخیر و به تفکیک هر پروفایل یا زنجیره، با دکمه Reset. در حالت proxy-only برای V2Ray، MASQUE، Aether و Tor هم حالا شمارش انجام می‌شود (ترافیک خود برنامه).
- پراکسی‌های عمومی را غریبه‌ها اداره می‌کنند؛ فقط برای سایت‌های HTTPS و نه برای ورود به حساب یا بانک.

**English**
- SOCKS5 finder: downloads public SOCKS5 lists (jsDelivr mirror fallback) and tests each proxy end-to-end with a verified-TLS request to Cloudflare's trace, showing latency, exit IP and country; exclude-country filter; one tap to use.
- DoH finder: collects DoH endpoints from the DNSCrypt resolver list (sdns:// stamps) and curl's DoH wiki; tests each with a real RFC 8484 query plus a censorship check (fake/private answers for a blocked domain). Use one or add all to the custom list.
- Data usage screen: live session up/down, today, this month, all time, last 7 days and per profile/chain, persistent with reset. Proxy-only V2Ray/MASQUE/Aether/Tor now counted via the app's own traffic counters.
- Sandbox test (JVM, same finder code): 435 DoH candidates → 96 of first 120 working; 7,055 SOCKS5 candidates → 76 of first 400 passed the TLS test. Not tested on a phone.

## v2.5.6-bridge-scanner-16 — v2rayNG-style sharing + Aether core

**فارسی**
- **اشتراک‌گذاری مثل v2rayNG**: در منوی هر پروفایل V2Ray / MASQUE / Aether این گزینه‌ها اضافه شد: «Share link (v2ray)» (لینک استاندارد `vless://` و `vmess://` و `trojan://` و `ss://` و `hysteria2://` و `wireguard://` و `masque://` و `aether://` برای کپی یا اشتراک)، «QR code (v2ray link)» و «Export full config (JSON)» (کانفیگ کامل Xray). در منوی اصلی هم «Export all as v2ray links» و «Export all as subscription (base64)» اضافه شد. خروجی Nilmah net (`slipnet://`) هم هنوز هست.
- لینک‌های `masque://` (فرمت V2Box / MahsaNG / Masque-Generator) و `aether://` حالا import می‌شوند (پیست، QR، ساب).
- **پروتکل جدید Aether** با هسته [CluvexStudio/Aether](https://github.com/CluvexStudio/Aether) v2.4.0 (آخرین نسخه، مجوز AGPL-3.0)، بدون تغییر و برای arm64، armv7 و x86_64:
  - حالت‌ها: MASQUE (H3 / H2)، WireGuard، gool (WireGuard داخل MASQUE، با IP خروجی دیگر)، MASQUE-in-MASQUE (آزمایشی).
  - اسکنر خود Aether با بررسی واقعی داده: turbo، balanced، thorough، verified، ironclad. دکمه «Scan with Aether» گیت‌وی سالم و کشور خروجی را نشان می‌دهد و می‌شود آن را پین کرد.
  - مبهم‌سازی noize (firewall، light، balanced، gfw، aggressive)، fragment برای ClientHello، QUIC v2 opener، SNI دلخواه، فیلتر کشور خروجی (مثلاً `!IR`)، quick reconnect، IPv4/IPv6.
  - هویت WARP را خود هسته می‌سازد و نگه می‌دارد. در زنجیره در هر لایه کار می‌کند (`--upstream`).
- «Aether» علامت تجاری CluvexStudio است و این برنامه وابسته به آن پروژه نیست.

**English**
- v2rayNG-style sharing: per-profile standard share link, QR of the link, and full Xray JSON export. Export-all as plain links or a base64 subscription. Import of `masque://` and `aether://` links.
- New Aether protocol: bundled CluvexStudio/Aether v2.4.0 (AGPL-3.0, unmodified) with MASQUE H3/H2, WireGuard, gool, MASQUE-in-MASQUE (experimental). Built-in data-validated scanner (turbo/balanced/thorough/verified/ironclad), noize profiles, fragment, QUIC v2 opener, SNI, exit-country filter, quick reconnect. Works in any chain layer via `--upstream`.
- Tested in the build sandbox (Linux build of the same release): MASQUE H3, MASQUE H2 + fragment, WireGuard, gool and MASQUE through a SOCKS upstream all gave `warp=on`. MASQUE-in-MASQUE did not connect there. Not tested on a phone. The Android binary needs Android 10+.

## v2.5.6-bridge-scanner-15 — MASQUE engine on the Masque-Generator method

**فارسی**
- موتور ساخت کانفیگ MASQUE حالا بر اساس روش [Masque-Generator](https://github.com/DarknessShade/Masque-Generator) (مجوز MIT) است.
- **گرفتن کلید WARP از استخر API**: چهار API به نوبت امتحان می‌شوند؛ اگر یکی خطا یا محدودیت 1015 داد، بعدی امتحان می‌شود. اگر همه خطا دادند، ثبت‌نام مستقیم با usque انجام می‌شود. Paste کردن JSON کلید هم ممکن است.
- **اجرا با خروجی بومی masque در هسته Xray** (نه usque): کلیدها در `masqueSettings.warp`، TLS با **SNI masking** (پیش‌فرض `tgju.org`، به‌علاوه لیست SNIهای سایت)، انتقال **[H2] TCP+TLS1.2** (پیش‌فرض) یا **[H3] QUIC**.
- **Fragment masking**: در H2، fragment روی ClientHello؛ در H3، بسته‌های noise (همان تنظیمات سایت).
- Endpointهای آماده: 162.159.198.2، 162.159.199.2، IPv6 رسمی، و masque1/2.bestcf.eu.cc. پورت‌ها: 443، 8095، 8443، 4443، 1701، 4500، 500.
- اسکنر حالا هر endpoint را با خود هسته Xray و همان SNI و تنظیمات تست می‌کند.
- MASQUE حالا در **هر لایه زنجیره** قابل استفاده است (از طریق dialerProxy)، هم H2 هم H3.

**English**
- MASQUE config engine now follows the Masque-Generator method (MIT): WARP key from a rotating API pool (next API on error / 1015), usque direct registration as fallback.
- Runs on Xray's native `masque` outbound with SNI masking (default `tgju.org`), H2 (TCP+TLS1.2, default) or H3 (QUIC), fragment (H2) / noise (H3) masking.
- Endpoint presets and generator ports; scanner verifies through Xray with the chosen SNI.
- MASQUE can now be any chain layer.
- Tested in the build sandbox: H2 + tgju.org, H3 + noise on port 4500, and H2 + fragment through a SOCKS chain all reached WARP (`warp=on`). Not tested on a phone.

## v2.5.6-bridge-scanner-14 — MASQUE (WARP) + config fetch + endpoint scanner

**فارسی**
- پروتکل جدید **MASQUE (WARP)** با هسته usque (نسخه 4.2.1، مجوز MIT). از منوی + کاشی «MASQUE» را بزنید.
- دکمه **Get WARP config**: یک اکانت رایگان Cloudflare WARP می‌سازد و کانفیگ را خودکار پر می‌کند. امکان Paste کردن `config.json` خود usque هم هست.
- **اسکنر Endpoint**: آی‌پی‌های رنج 162.159.198.x و 162.159.199.x را روی پورت‌های 443، 500، 1701، 4500، 4443، 8443 و 8095 پروب می‌کند، بعد سریع‌ترین‌ها را با اتصال واقعی MASQUE تست می‌کند. روی نتیجه بزنید تا انتخاب شود.
- انتقال: HTTP/3 (QUIC) یا HTTP/2 (TCP+TLS)، و SNI قابل تغییر.
- دکمه «Test MASQUE connection» برای تست واقعی اتصال.
- در حالت VPN، UDP و DNS هم از طریق تونل رد می‌شوند.
- در زنجیره (Chain)، MASQUE فقط می‌تواند لایه اول (بالایی) باشد؛ مثلاً MASQUE → V2Ray.
- هسته MASQUE فقط در نسخه arm64-v8a (و x86_64) هست؛ نسخه armeabi-v7a آن را ندارد.

**English**
- New **MASQUE (WARP)** protocol using the bundled usque core (v4.2.1, MIT), shipped as `libusque.so`.
- **Get WARP config** registers a free Cloudflare WARP device; a usque `config.json` can also be pasted.
- **Endpoint scanner**: QUIC probe of 162.159.198.x / 162.159.199.x on ports 443, 500, 1701, 4500, 4443, 8443, 8095, then a real MASQUE connection test of the fastest 12.
- Transport HTTP/3 (QUIC) or HTTP/2 (TCP+TLS); custom SNI.
- MASQUE can only be the first layer of a chain.

## v2.5.6-bridge-scanner-12
- چند لایه V2Ray همزمان در زنجیره (هر لایه یک پروسه Xray جدا). / Several V2Ray layers in one chain.
- رفع خطای «Chain connection failed» در زنجیره Tor → V2Ray (ساخت رابط VPN بعد از لایه‌ها). / Tor-first chains now bring up the VPN interface.
- انتخاب پروفایل و زنجیره دیگر همزمان «Selected» نمی‌شوند. / Profile and chain selection are exclusive.

## v2.5.6-bridge-scanner-11
- زمان انتظار بررسی TLS پشت لایه زنجیره 45 ثانیه. / TLS pin timeout 45 s behind a chain layer.
- پیام خطای واضح‌تر زنجیره. / Clearer chain errors.

## v2.5.6-bridge-scanner-9
- تغییر نام برنامه به **Nilmah net** (`app.nilmahnet`). / App renamed to Nilmah net.
- V2Ray در هر جای زنجیره (از طریق `dialerProxy`). / V2Ray usable in any chain position.

## v2.5.6-bridge-scanner-7
- رفع رد نشدن دیتا در حالت VPN برای V2Ray (UDP ASSOCIATE استاندارد). / Fixed V2Ray VPN mode (DNS/UDP).

## v2.5.6-bridge-scanner-5
- «Allow insecure» با پین خودکار گواهی سرور (Xray 26). / Allow insecure auto-pins the server certificate.
- امضای ثابت؛ آپدیت‌ها روی نسخه قبلی نصب می‌شوند. / Fixed signing key, updates install over.

## v2.5.6-bridge-scanner-3
- هسته V2Ray (Xray v26.11.9): VLESS، VMess، Trojan، Shadowsocks، SOCKS، HTTP، WireGuard، Hysteria2 و JSON سفارشی؛ ایمپورت لینک و سابسکریپشن. / Xray core with v2rayNG-style editor and link/subscription import.

## v2.5.6-bridge-scanner-2
- اسکنر پل‌های Tor. / Tor bridge scanner.
