<div align="center">

<img src="docs/images/banner.png" alt="TITAN TUNNEL" width="100%">

# TITAN TUNNEL

**A tunnel engine with a web panel for servers in Iran and abroad, built in Rust**

**موتور تانل با پنل وب برای سرورهای ایران و خارج، نوشته‌شده با Rust**

<a href="https://github.com/AbolfazlMollazadeh/titan/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/AbolfazlMollazadeh/titan?label=release&labelColor=1b1b1d&color=ff4036"></a>
<img alt="Rust 1.89+" src="https://img.shields.io/badge/rust-1.89%2B-ff4036?logo=rust&labelColor=1b1b1d">
<img alt="Linux AMD64 and ARM64" src="https://img.shields.io/badge/linux-amd64%20%7C%20arm64-ff4036?logo=linux&logoColor=white&labelColor=1b1b1d">
<a href="LICENSE"><img alt="AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-ff4036?labelColor=1b1b1d"></a>
<br>
<a href="https://github.com/AbolfazlMollazadeh/titan/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/AbolfazlMollazadeh/titan?style=flat&label=stars&labelColor=1b1b1d&color=ff4036"></a>
<a href="https://github.com/AbolfazlMollazadeh/titan/releases"><img alt="Downloads" src="https://img.shields.io/github/downloads/AbolfazlMollazadeh/titan/total?label=downloads&labelColor=1b1b1d&color=ff4036"></a>

### [فارسی](#fa) · [English](#en) · [Download / دانلود](https://github.com/AbolfazlMollazadeh/titan/releases/latest) · [Report / گزارش](https://github.com/AbolfazlMollazadeh/titan/issues/new/choose)

</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/AbolfazlMollazadeh/titan/main/install.sh)
```

> [!WARNING]
> **Experimental.** Tested in a lab, never on a real line between two countries. Try it next to your present tunnel, not in place of it.
>
> **آزمایشی است.** فقط در آزمایشگاه تست شده، نه روی خط واقعی بین دو کشور. کنار تانل فعلی‌تان امتحانش کنید، نه به‌جای آن.

---

<a id="fa"></a>

<div dir="rtl">

# فارسی

<img src="docs/images/overview.png" alt="TITAN web panel" width="820">

## چه کار می‌کند؟

پورت‌های سرور ایران را از داخل یک تانل به سرور خارج می‌رساند. یک سرور ایران پنل وب دارد؛ بقیهٔ سرورها (خارج یا ایران) فقط یک نود سبک دارند و از همان پنل کنترل می‌شوند. ساخت تانل، پورت‌ها، تست‌ها و لاگ‌ها همه در پنل است.

* **فالبک خودکار:** اگر پروتکل اصلی قطع شود یا زیاد پکت گم کند، کاربرهای تازه خودکار از پروتکل بعدی می‌روند؛ مثلاً TCP، بعد HEKATON، بعد WS.
* **اصلاح خطا:** در TITAN UDP، Spoof و VIP بخشی از بسته‌های گم‌شده بدون ارسال دوباره بازسازی می‌شود.
* **بالانسر:** یک پورت روی چند تانل، بر اساس کیفیت، پکت‌لاست یا سرعت.
* **پیدا کردن بهترین تانل:** خودکار، از روی سخت‌افزار دو سرور و تست واقعی روی خط خودتان، برای کار روزمره، دانلود، بازی و تماس، یا سرور ضعیف.
* **تست واقعی از داخل پنل:** مقایسهٔ پروتکل‌ها بین دو سرور خودتان، تست سرعت و پیدا کردن گلوگاه.
* **آپدیت با راه برگشت:** اگر نسخهٔ تازه بالا نیاید، نسخهٔ قبلی خودش برمی‌گردد.

## پروتکل‌ها

| دسته | پروتکل‌ها | رمزنگاری |
|---|---|---|
| **Reverse**: سرور خارج به ایران وصل می‌شود | TCP، WS، HEKATON | دارد، TLS 1.3 دوطرفه |
| **Direct**: هر دو سرور به هم دسترسی دارند | TITAN UDP، Raw TCP، ESP، Spoof | دارد، AES-256-GCM |
| | **TITAN FUSION**: هم‌زمان روی ESP، AH، GRE، L2TP و ICMP؛ اگر یکی بسته شود بقیه ادامه می‌دهند | دارد، AES-256-GCM |
| | AH، EtherIP، L2TP، 6in4، SCTP، DCCP، IPComp، UDP-Lite، HIP، MPLS-in-IP (بسته‌های TITAN UDP پشت هدر همان پروتکل) | دارد، AES-256-GCM |
| | IPIP، GRE، ICMP | **ندارد** |
| **VIP**: یک موتور با شش شکل بسته | UDP، TCP، ICMP، GRE، IPIP، Bare IP | دارد، با الگوریتم انتخابی؛ قابل خاموش‌کردن |

**از کجا شروع کنم؟** در پنل **Find the best tunnel** را بزنید و بگویید تانل را برای چه می‌خواهید. TITAN سخت‌افزار هر دو سرور را می‌بیند، پروتکل‌ها را روی خط خودتان واقعاً امتحان می‌کند و بهترین را با دلیل پیشنهاد می‌دهد؛ با یک دکمه نصبش کنید. اگر عجله دارید، با **HEKATON** در دستهٔ Reverse شروع کنید.

## پیش‌نیاز

* دو سرور لینوکس با systemd و glibc نسخهٔ ۲.۳۱ یا بالاتر (مثل Ubuntu 20.04 به بالا)، دسترسی root
* پردازندهٔ AMD64 یا ARM64 (با دستور `uname -m` ببینید: `x86_64` یعنی amd64 و `aarch64` یعنی arm64)
* باز بودن پورت پنل و پورت تانل در فایروال. TITAN فایروال را تغییر نمی‌دهد.

## نصب

**۱. روی سرور ایران** با کاربر root:

</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/AbolfazlMollazadeh/titan/main/install.sh)
```

<div dir="rtl">

به چند سؤال جواب بدهید؛ Enter پیشنهاد خودش را قبول می‌کند. این دستور آخرین نسخه را از گیت‌هاب می‌گیرد، چک‌سام آن را بررسی می‌کند و بعد نصب می‌کند.

آخر نصب، آدرس پنل نشان داده می‌شود. **رمز را همان‌جا ذخیره کنید؛ دوباره نشان داده نمی‌شود.** هشدار مرورگر به‌خاطر گواهی خودامضا است؛ اثر انگشت آن را یک بار با چیزی که نصب نشان داد مقایسه کنید.

<details>
<summary><b>گیت‌هاب روی سرور باز نمی‌شود؟ نصب دستی</b></summary>

<br>

دو فایل نسخهٔ خودتان (`amd64` یا `arm64`) را از [صفحهٔ دانلود](https://github.com/AbolfazlMollazadeh/titan/releases/latest) با گوشی یا کامپیوتر بگیرید، روی سرور کنار هم آپلود کنید و بزنید:

<div dir="ltr">

```bash
sha256sum -c TITAN-v0.1.21-linux-amd64.tar.gz.sha256 && tar xzf TITAN-v0.1.21-linux-amd64.tar.gz
cd TITAN-v0.1.21-linux-amd64 && sudo ./install.sh iran
```

</div>

در این روش هیچ چیزی از اینترنت دانلود نمی‌شود.

</details>

**۲. روی سرور خارج**

در پنل: **Nodes** و بعد **Add node**. یک نام بدهید، دستور یک‌خطی را کپی کنید و روی سرور خارج اجرا کنید. این دستور یک بار و تا ۳۰ دقیقه کار می‌کند و برنامه را از پنل خودتان می‌گیرد، نه از گیت‌هاب.

**۳. ساخت تانل**

در پنل: **New tunnel**، سپس دسته، پروتکل، دو سرور و پورت‌ها. پنل هر دو طرف را تنظیم می‌کند. در مرحلهٔ پورت‌ها می‌توانید **Fallback** را هم روشن کنید.

## فالبک

<img src="docs/images/fallback.png" alt="Fallback" width="720">

* برای تانل موجود: منوی سه‌نقطه، **Add fallback**. تا چهار پروتکل با ترتیب دلخواه.
* در آزمایشگاه: قطع کامل بعد از ۵ تا ۹ ثانیه و پکت‌لاست بالای حد (پیش‌فرض ۵٪) معمولاً بعد از ۷ تا ۲۴ ثانیه تشخیص داده شد.
* وقتی پروتکل اصلی حدود یک دقیقه سالم بماند، کاربرهای تازه برمی‌گردند.
* اتصال TCP باز منتقل نمی‌شود؛ برنامه باید دوباره وصل شود.

## آپدیت، برگشت و حذف

**آپدیت:** همان دستور نصب را دوباره بزنید. اول در `/root` بکاپ می‌گیرد، بعد آپدیت می‌کند و تانل‌ها و تنظیمات می‌مانند. اگر از قبل آخرین نسخه را داشته باشید، کاری نمی‌کند. اول سرور ایران، بعد هر نود از پنل: **Nodes** و بعد **Update**.

</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/AbolfazlMollazadeh/titan/main/install.sh)

titan update --rollback            # back to the version before / برگشت به نسخهٔ قبل
titan uninstall                    # asks first / اول می‌پرسد
```

<div dir="rtl">

با فایل دستی: `titan update TITAN-v0.1.21-linux-amd64.tar.gz` در حالی که `.sha256` کنارش باشد.

فایل بکاپ کلیدهای خصوصی دارد؛ آن را به کسی ندهید.

## مشکل پیش آمد؟

| نشانه | چه کنم |
|---|---|
| تانل روی Connecting یا Waiting مانده | پورت تانل را در فایروال **هر دو سرور** و پنل دیتاسنتر باز کنید (HEKATON هم TCP و هم UDP). GRE، IPIP، ICMP و بیشتر پروفایل‌های VIP باید خود پروتکل IP باز باشد، نه فقط پورت. |
| وصل است ولی کند است | در صفحهٔ تانل، **What limits real users** را بزنید؛ بعد در Tests پروتکل‌ها را مقایسه کنید. |
| نود آفلاین است | روی همان سرور: `journalctl -u titan-agent -n 50` |
| آدرس پنل یا رمز را گم کرده‌ام | روی سرور ایران `titan` را بزنید: آدرس را نشان می‌دهد و رمز تازه می‌سازد. |
| پنل باز نمی‌شود | روی سرور ایران: `systemctl status titan-panel`. تانل‌ها بدون پنل هم کار می‌کنند. |
| بقیه | `sudo titan diagnose` گلوگاه را پیدا می‌کند و چیزی را تغییر نمی‌دهد. |

## کمک به تست

نتیجه را، خوب یا بد، در [Issues](https://github.com/AbolfazlMollazadeh/titan/issues/new/choose) بنویسید: پروتکل، سیستم‌عامل دو سرور، سرعت و پکت‌لاست. **قبل از فرستادن، آی‌پی واقعی، توکن و رمز را پاک کنید.**

## محدودیت‌های مهم

* VIP، TITAN UDP، Raw TCP و Spoof فقط بین دو سرور TITAN کار می‌کنند. Spoof به آدرس‌های جعلی هر دو سرور نیاز دارد و هر دو ارائه‌دهنده باید بستهٔ اسپوف‌شده را بیرون بدهند.
* ترافیک رمز می‌شود ولی **پنهان نمی‌شود**؛ ادعایی دربارهٔ شناسایی‌نشدن وجود ندارد.
* IPIP، GRE و ICMP رمزنگاری ندارند؛ فقط برای ترافیکی که خودش رمز شده است.
* بررسی امنیتی مستقل انجام نشده و فایل‌ها چک‌سام دارند، نه امضا.

فهرست کامل: [docs/LIMITATIONS.md](docs/LIMITATIONS.md) (انگلیسی)

</div>

---

<a id="en"></a>

# English

## What it does

TITAN carries the ports of a server in Iran through a tunnel to a foreign server. One Iran server has the web panel; all other servers, foreign or in Iran, run a lightweight node and are controlled from that panel. Tunnels, ports, tests and logs are all in the panel.

* **Fallback:** if the main protocol is cut off or loses too many packets, new users go over the next one by themselves, for example TCP, then HEKATON, then WS.
* **Error correction:** TITAN UDP, Spoof and VIP rebuild part of the lost packets without sending them again.
* **Balancer:** one port over several tunnels, by quality, loss or speed.
* **Finds the best tunnel:** by itself, from the hardware of both servers and real tests on your own line, for everyday use, downloads, games and calls, or a small server.
* **Real tests in the panel:** compare the protocols between your own two servers, test the speed, find the bottleneck.
* **Updates with a way back:** if a new version does not start, the old one is put back by itself.

## Protocols

| Category | Protocols | Runs in | Encrypted |
|---|---|---|---|
| **Reverse**: the foreign server calls Iran | TCP, WS, HEKATON | TITAN | Yes, mutual TLS 1.3 |
| **Direct**: both servers reach each other | TITAN UDP, Raw TCP, Spoof | TITAN | Yes, Noise and AES-256-GCM |
| | ESP | Linux kernel | Yes, IPsec with AES-256-GCM |
| | **TITAN FUSION**: ESP, AH, GRE, L2TP and ICMP at the same time; when one is blocked, the others carry on | TITAN | Yes, Noise and AES-256-GCM |
| | AH, EtherIP, L2TP, 6in4, SCTP, DCCP, IPComp, UDP-Lite, HIP, MPLS-in-IP: TITAN UDP's sealed packets behind the header of that IP protocol | TITAN | Yes, Noise and AES-256-GCM |
| | IPIP, GRE, ICMP | kernel, kernel, TITAN | **No** |
| **VIP**: one engine, six packet profiles | UDP, TCP, ICMP, GRE, IPIP, Bare IP | TITAN | Yes, cipher of your choice; can be switched off |

**Where to start?** Press **Find the best tunnel** in the panel and say what the tunnel is for. TITAN looks at the hardware of both servers, really tries the protocols on your own line and recommends the best one with its reasons; one button installs it. In a hurry, start with **HEKATON** in the category Reverse.

## Requirements

* Two Linux servers with systemd and glibc 2.31 or later (such as Ubuntu 20.04 and newer), root access
* AMD64 or ARM64 (`uname -m`: `x86_64` = amd64, `aarch64` = arm64)
* The panel port and the tunnel port open in the firewall. TITAN never changes it.

## Install

**1. On the Iran server**, as root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/AbolfazlMollazadeh/titan/main/install.sh)
```

Answer a few questions; Enter accepts the suggestion. The command gets the latest release from GitHub, checks its SHA-256 and installs it.

At the end it shows the address of the panel. **Save the password; it is not shown again.** The browser warns about the self-signed certificate; compare its fingerprint once with the one the installer shows.

<details>
<summary><b>The server cannot reach GitHub? Install by hand</b></summary>

<br>

Get the two files for your processor (`amd64` or `arm64`) from the [download page](https://github.com/AbolfazlMollazadeh/titan/releases/latest) elsewhere, copy them next to each other to the server, then:

```bash
sha256sum -c TITAN-v0.1.21-linux-amd64.tar.gz.sha256 && tar xzf TITAN-v0.1.21-linux-amd64.tar.gz
cd TITAN-v0.1.21-linux-amd64 && sudo ./install.sh iran
```

Nothing is downloaded this way.

</details>

**2. On the foreign server**

In the panel: **Nodes > Add node**. Enter a name, copy the command and run it on that server. It works once, for 30 minutes, and gets the program from your own panel, not from GitHub.

**3. Make a tunnel**

In the panel: **New tunnel**, then category, protocol, the two servers and the ports. The panel sets up both sides. **Fallback** can be switched on in the step with the ports.

<table><tr>
<td><img src="docs/images/vip.png" alt="New VIP tunnel" width="620"></td>
<td><img src="docs/images/phone.png" alt="The panel on a phone" width="200"></td>
</tr></table>

## Fallback

* For an existing tunnel: menu with the three dots, **Add fallback**. Up to four protocols in the order you like.
* In the lab a cut was noticed after 5 to 9 seconds, loss above the limit (5 % unless changed) usually after 7 to 24.
* New users go back when the main protocol was good for about a minute.
* Open TCP connections are not moved; the program must connect again.

## Update, way back, removal

Run the install command again. It makes a backup in `/root`, then updates; tunnels and settings stay. If you have the latest version it does nothing. The Iran server first, then each node from the panel: **Nodes**, then **Update**.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/AbolfazlMollazadeh/titan/main/install.sh)

titan update --rollback            # back to the version before
titan uninstall                    # asks first
```

By hand: `titan update TITAN-v0.1.21-linux-amd64.tar.gz` with the `.sha256` file next to it. A backup holds private keys: keep it to yourself.

Details: [docs/UPGRADE.md](docs/UPGRADE.md), [docs/ROLLBACK.md](docs/ROLLBACK.md)

## Something does not work

| Sign | What to do |
|---|---|
| The tunnel stays in Connecting or Waiting | Open the tunnel port in the firewall of **both servers** and of the provider (HEKATON: TCP and UDP). GRE, IPIP, ICMP and most VIP profiles need the IP protocol itself, not just a port. |
| Connected but slow | **What limits real users** on the page of the tunnel; then compare the protocols in Tests. |
| A node is offline | On that server: `journalctl -u titan-agent -n 50` |
| Lost the address or the password | On the Iran server run `titan`: it shows the address and makes a new password. |
| The panel does not open | On the Iran server: `systemctl status titan-panel`. Tunnels work without the panel. |
| Anything else | `sudo titan diagnose` looks for the bottleneck and changes nothing. |

## Help testing

Tell the result, good or bad, in [Issues](https://github.com/AbolfazlMollazadeh/titan/issues/new/choose): protocol, system of both servers, speed and loss. **Remove real addresses, tokens and passwords first.**

## Important limits

* VIP, TITAN UDP, Raw TCP and Spoof work between two TITAN servers only. Spoof needs the forged addresses of both ends, and both providers must let spoofed packets out.
* Traffic is encrypted, **not hidden**; no claim is made that it cannot be recognised.
* IPIP, GRE and ICMP are not encrypted; use them only for traffic that already is.
* No external security audit; archives have checksums, no signatures.

The full list: [docs/LIMITATIONS.md](docs/LIMITATIONS.md)

## Documents

| | |
|---|---|
| [INSTALL](docs/INSTALL.md) · [UPGRADE](docs/UPGRADE.md) · [ROLLBACK](docs/ROLLBACK.md) | installation, upgrade, way back, backup, removal |
| [PANEL](docs/PANEL.md) | the web panel |
| [VIP](docs/VIP.md) · [HEKATON](docs/HEKATON.md) · [MODES](docs/MODES.md) | the protocols and their settings |
| [ARCHITECTURE](docs/ARCHITECTURE.md) · [SECURITY](docs/SECURITY.md) | how it works, how it is protected |
| [TEST-RESULTS](docs/TEST-RESULTS.md) · [PERFORMANCE](docs/PERFORMANCE-REPORT.md) | what was tested and measured, and what was not |
| [BUILD](docs/BUILD.md) · [CHANGELOG](CHANGELOG.md) | building from source, changes |

## License

[AGPL-3.0-only](LICENSE). Parts of others: [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
