# Nilmah net – Changelog / تغییرات

Nilmah net is a modified build of [SlipNet](https://github.com/anonvector/SlipNet) (AGPL-3.0).
APKs: see [Releases](https://github.com/5niaz/SlipNet/releases). Older releases are kept.

---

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
