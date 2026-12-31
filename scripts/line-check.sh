#!/usr/bin/env bash
# What does the line between two servers let through? For lines on which nodes connect and then fall silent.
# First on one server, without anything behind it; it shows the command for the other one, which makes the calls:
#   bash <(curl -fsSL https://raw.githubusercontent.com/AbolfazlMollazadeh/titan/main/scripts/line-check.sh)
# Opens one port for ten minutes, sends about 8 MB, changes nothing. Addresses are left out of the result.
set -u
[[ $EUID -eq 0 ]] || { echo 'run as root (sudo -i first)'; exit 1; }
command -v python3 >/dev/null || { echo 'python3 is missing on this server'; exit 1; }
HERE=foreign; [[ ! -f /etc/titan/panel.toml && ! -f /etc/titan/tunnels/panel.toml ]] || HERE=iran; export HERE
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
cat >"$D/line.py" <<'P'
import fcntl, hmac, os, secrets, socket, ssl, struct, sys, threading, time
D, mode = sys.argv[1:3]
IRAN = os.environ.get("HERE") == "iran"
HERE, FAR = ("Iran", "foreign") if IRAN else ("foreign", "Iran")
STALL, BULK = 5, 1 << 19
def unsent(s):  # bytes the other end has not confirmed
    return struct.unpack("i", fcntl.ioctl(s.fileno(), 0x5411, b"\0" * 4))[0]
def push(s, total, each=16384, gap=0):
    """Send; returns bytes confirmed and seconds until it was all through or nothing moved any more."""
    s.settimeout(.5); t0 = last = time.time(); sent = best = 0; piece = os.urandom(each)
    while True:
        if sent < total:
            try: sent += s.send(piece[: total - sent])
            except (TimeoutError, ssl.SSLWantWriteError): pass
            except OSError as e: return best, time.time() - t0, "cut: " + type(e).__name__
        if gap: time.sleep(gap)
        try: done = max(0, sent - unsent(s))
        except OSError: done = best
        if done > best: best, last = done, time.time()
        if sent >= total and done >= total: return best, time.time() - t0, "complete"
        if time.time() - last > STALL: return best, last - t0, "FROZE"
        if sent >= total: time.sleep(.05)
def pull(s, total):
    s.settimeout(STALL); t0 = last = time.time(); n = 0
    while n < total:
        try: b = s.recv(65536)
        except TimeoutError: return n, last - t0, "FROZE"
        except OSError as e: return n, last - t0, "cut: " + type(e).__name__
        if not b: return n, last - t0, "ended"
        n += len(b); last = time.time()
    return n, last - t0, "complete"
PORTS = (443, 80, 8443)
# IP protocols without ports, each with the start its packets have.
RAW = {47: ("GRE", b"\0\0\x08\0"), 4: ("IPIP", b"\x45\0\x04\0\0\0\0\0\x40\x11\0\0\x0a\x09\x09\x01\x0a\x09\x09\x02"), 50: ("ESP", b"\0\0\x30\x39\0\0\0\x01"), 58: ("Bare IP", b"\x80\0\0\0\0\0\0\0")}
def raw(n): return socket.socket(socket.AF_INET, socket.SOCK_RAW, n)
def echo(kind, n): b = struct.pack("!BBHHH", kind, 0, 0, 7, n & 0xffff); return b
def closed(b):  # checksum of ICMP
    x = sum(struct.unpack(f"!{len(b) // 2}H", b)); x = (x >> 16) + (x & 0xffff); x += x >> 16
    return b[:2] + struct.pack("!H", ~x & 0xffff) + b[4:]
def line(s):
    b = b""
    while not b.endswith(b"\n") and len(b) < 100:
        x = s.recv(1)
        if not x: break
        b += x
    return b.decode("ascii", "replace").split()
def work(s, what, serve):
    way, kind = what.split("-"); out = (way == "up") != serve
    if kind == "bulk": return push(s, BULK) if out else pull(s, BULK)
    return push(s, 20 * 1000, 1000, 1) if out else pull(s, 20 * 1000)
if mode == "serve":
    host = sys.argv[3]; key = secrets.token_hex(8)
    try: l = socket.create_server(("::", 0), family=socket.AF_INET6, dualstack_ipv6=True)
    except (OSError, ValueError): l = socket.create_server(("0.0.0.0", 0))
    port = l.getsockname()[1]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", port))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(D + "/c", D + "/k")
    seen = []
    def one(s):
        try:
            s.settimeout(15); w = line(s)
            if len(w) != 3 or not hmac.compare_digest(w[0], key): return
            if not seen: seen.append(1); print("\nThe other server is here. The result appears THERE, in about one minute.", flush=True)
            if w[1] == "tls": s = ctx.wrap_socket(s, server_side=True)
            s.sendall(b"go\n"); work(s, w[2], True); time.sleep(1)
        except (OSError, ValueError): pass
        finally: s.close()
    def udp(u):
        got = {}
        while True:
            b, a = u.recvfrom(2000)
            if b[:16] != key.encode(): continue
            if b[16:17] == b"?": 
                for i in range(34): u.sendto(key.encode() + b"d" + struct.pack("!H", got.get(a, 0)) + b"x" * 1100, a); time.sleep(.002)
            else: got[a] = got.get(a, 0) + 1
    threading.Thread(target=udp, args=(u,), daemon=True).start()
    def protocol(n):
        s = raw(n); got = {}; told = {}; head = RAW[n][1]
        while True:
            b, a = s.recvfrom(3000); b = b[(b[0] & 15) * 4 + len(head):]; a = a[0]
            if b[:16] != key.encode() or b[16:17] not in (b"u", b"?"): continue
            if b[16:17] == b"u": got[a] = got.get(a, 0) + 1
            elif time.time() - told.get(a, 0) > 5:
                told[a] = time.time()
                for i in range(100): s.sendto(head + key.encode() + b"d" + struct.pack("!H", got.get(a, 0)) + b"x" * 1001, (a, 0)); time.sleep(.002)
    for n in RAW: threading.Thread(target=protocol, args=(n,), daemon=True).start()
    more = []
    for q in PORTS:
        try: more.append(socket.create_server(("0.0.0.0", q)))
        except OSError: print(f"(port {q} is in use here and is left out)")
    try: v = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); v.bind(("0.0.0.0", 443)); threading.Thread(target=udp, args=(v,), daemon=True).start()
    except OSError: pass
    print(f"Now run this on the {FAR.upper()} server, within ten minutes, and send what it prints THERE:\n")
    print(f"bash <(curl -fsSL https://raw.githubusercontent.com/AbolfazlMollazadeh/titan/main/scripts/line-check.sh) {host} {port} {key}\n", flush=True)
    print(f"Nothing more happens here until then. Port {port} is open meanwhile, and 443, 80, 8443 if they were free. Ctrl-C ends it.", flush=True)
    l.settimeout(5); end = time.time() + 600; slots = threading.Semaphore(16)
    def held(s):
        with slots: one(s)
    def extra(l):
        while True: s, _ = l.accept(); threading.Thread(target=held, args=(s,), daemon=True).start()
    for x in more: threading.Thread(target=extra, args=(x,), daemon=True).start()
    while time.time() < end:
        try: s, _ = l.accept()
        except TimeoutError: continue
        threading.Thread(target=held, args=(s,), daemon=True).start()
    print("\nTime is up." if seen else f"\nTime is up and the other server never got here. Was the command run there? Does a firewall close port {port}?")
else:
    host, port, key = sys.argv[3], int(sys.argv[4]), sys.argv[5]; lock = threading.Lock()
    print("== takes about one minute", flush=True)
    try: socket.create_connection((host, port), 10).close()
    except OSError as e: sys.exit(f"The other server cannot be reached at port {port} ({type(e).__name__}). Is the command still open there (ten minutes)? Is a firewall in the way?")
    def one(label, tls, what, sni=None, port=port):
        try:
            t = time.time(); s = socket.create_connection((host, port), 10); rtt = (time.time() - t) * 1000
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); s.sendall(f"{key} {'tls' if tls else 'tcp'} {what}\n".encode())
            if tls:
                c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE; s = c.wrap_socket(s, server_hostname=sni)
            assert line(s) == ["go"], "no answer"
            n, t, end = work(s, what, False); r = f"{n / 1000:7.0f} kB in {t:5.1f} s  {end}   (connect {rtt:.0f} ms)"
            s.close()
        except Exception as e: r = f"no connection: {type(e).__name__} {e}"[:90]
        with lock: print(f"  {label:<34}{r}", flush=True)
    print(f"== {HERE} calls {FAR}. Slowly, 20 seconds"); T = [threading.Thread(target=one, args=a) for a in ((f"plain, {HERE} to {FAR}", False, "up-slow"), (f"plain, {FAR} to {HERE}", False, "down-slow"), (f"TLS, {HERE} to {FAR}", True, "up-slow"), (f"TLS, {FAR} to {HERE}", True, "down-slow"))]
    [t.start() for t in T]; [t.join() for t in T]
    print("== 500 kB at once")
    for w, word in (("up-bulk", f"{HERE} to {FAR}"), ("down-bulk", f"{FAR} to {HERE}")):
        one("plain, " + word, False, w); one("TLS, " + word, True, w); one("TLS with a name, " + word, True, w, "titan")
    print("== the same with TLS on well-known ports")
    T = [threading.Thread(target=one, args=(f"{q}, {x} to {y}", True, w, None, q)) for q in PORTS for w, x, y in (("up-bulk", HERE, FAR), ("down-bulk", FAR, HERE))]
    [t.start() for t in T]; [t.join() for t in T]
    print(f"== without connections: packets of 1 kB that arrived, of 100    {HERE} to {FAR}   {FAR} to {HERE}")
    ip = socket.gethostbyname(host)
    def packets(label, s, to, head, skip):
        try:
            for i in range(100): s.sendto(head + key.encode() + b"u" + b"x" * 1003, to); time.sleep(.004)
            time.sleep(.5); s.settimeout(3); n = 0; up = "?"
            for i in range(3): s.sendto(head + key.encode() + b"?", to)
            end = time.time() + 6
            while n < 100 and time.time() < end:
                b, a = s.recvfrom(3000)
                if a[0] != ip: continue
                if skip: b = b[(b[0] & 15) * 4 + len(head):]
                if b[:17] == key.encode() + b"d": n += 1; up = struct.unpack("!H", b[17:19])[0]
        except TimeoutError: pass
        except OSError as e: label += f" ({e.strerror})"
        with lock: print(f"  {label:<34}{up!s:>28}{n:>18}", flush=True)
    def ping():
        s = raw(1); s.settimeout(2); n = 0; mark = key.encode() + b"p" * 984
        for i in range(100): s.sendto(closed(echo(8, i) + mark), (ip, 0)); time.sleep(.004)
        try:
            while n < 100:
                b, a = s.recvfrom(3000)
                if a[0] == ip and b[(b[0] & 15) * 4] == 0 and b.endswith(mark): n += 1
        except TimeoutError: pass
        with lock: print(f"  {'ICMP (there and back)':<34}{n:>28}{n:>18}", flush=True)
    U = lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    packets(f"UDP {port}", U(), (ip, port), b"", 0); packets("UDP 443", U(), (ip, 443), b"", 0); ping()
    for n, (name, head) in RAW.items(): packets(name, raw(n), (ip, 0), head, 1)
P
if [[ $# -eq 0 ]]; then
  H=$(sed -n 's/^address *= *"\(.*\)"/\1/p' /etc/titan/tunnels/panel.toml /etc/titan/panel.toml 2>/dev/null | head -n1); [[ -n $H ]] || H=$(hostname -I | awk '{print $1}')
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$D/k" -out "$D/c" -days 2 -subj /CN=line >/dev/null 2>&1 || { echo 'openssl is missing on this server'; exit 1; }
  python3 -I "$D/line.py" "$D" serve "$H"
else
  [[ $# -eq 3 && $1 =~ ^[0-9A-Za-z.:-]+$ && $2 =~ ^[0-9]+$ && $3 =~ ^[0-9a-f]{16}$ ]] || { echo 'copy the whole command that the other server shows'; exit 1; }
  {
    echo "== $(titan version 2>/dev/null) | $(. /etc/os-release; echo "$PRETTY_NAME") | $(uname -r) | mtu_probing $(cat /proc/sys/net/ipv4/tcp_mtu_probing) | $(systemctl is-active titan titan-agent 2>/dev/null | tr '\n' ' ')restarts $(systemctl show -p NRestarts --value titan-agent 2>/dev/null)"
    echo '== the node says'; journalctl -u titan-agent -n 14 --no-pager -o short-iso 2>/dev/null | cut -d' ' -f1,4-
    python3 -I "$D/line.py" "$D" call "$1" "$2" "$3"
  } 2>&1 | sed -uE 's/([0-9]{1,3}\.){3}[0-9]{1,3}/IP/g; s/titannode[12]_[A-Za-z0-9_-]+/CODE/g'
  echo '== end. Send all of this.'
fi
