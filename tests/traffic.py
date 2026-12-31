#!/usr/bin/env python3
"""Traffic generator for the TITAN integration tests (standard library only)."""
import hashlib, os, random, socket, socketserver, struct, sys, threading, time

def big_buffer(s):
    """Beyond rmem_max (root only), so that a busy test host does not look like tunnel loss."""
    s.setsockopt(socket.SOL_SOCKET, 33, 8 << 20)  # SO_RCVBUFFORCE

def serve(tcp_ports, udp_ports):
    class Echo(socketserver.BaseRequestHandler):
        def handle(self):
            while (d := self.request.recv(65536)):
                self.request.sendall(d)
    class S(socketserver.ThreadingTCPServer):
        allow_reuse_address = True; daemon_threads = True; request_queue_size = 1024
    def udp(p):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        big_buffer(s)
        s.bind(("127.0.0.1", p))
        while True:
            try: d, a = s.recvfrom(65535); s.sendto(d, a)
            except OSError: pass
    for p in tcp_ports: threading.Thread(target=S(("127.0.0.1", p), Echo).serve_forever, daemon=True).start()
    for p in udp_ports: threading.Thread(target=udp, args=(p,), daemon=True).start()
    print("ready", flush=True); threading.Event().wait()

def tcp_one(host, port, size, res, i):
    """Send random data, half-close, expect the identical bytes, then EOF."""
    try:
        s = socket.create_connection((host, port), 15); s.settimeout(30)
        data = os.urandom(size)
        def tx():
            try: s.sendall(data); s.shutdown(socket.SHUT_WR)
            except OSError: pass
        t = threading.Thread(target=tx, daemon=True); t.start()
        h, n = hashlib.sha256(), 0
        while (d := s.recv(65536)): h.update(d); n += len(d)
        res[i] = n == size and h.digest() == hashlib.sha256(data).digest()
    except OSError as e: res[i] = repr(e)

def tcp(host, port, conns, size):
    res = [None] * conns; t0 = time.time()
    ts = [threading.Thread(target=tcp_one, args=(host, port, size, res, i)) for i in range(conns)]
    [t.start() for t in ts]; [t.join() for t in ts]
    ok = sum(r is True for r in res)
    print(f"tcp {ok}/{conns} connections intact, {size} bytes each, {time.time()-t0:.2f}s", *{str(r) for r in res if r is not True})
    return ok == conns

def udp(host, port, count, size, min_pct):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); big_buffer(s); s.connect((host, port)); s.settimeout(1.5)
    want = {struct.pack("!I", i) + random.randbytes(size - 4) for i in range(count)}; got = []
    def rx():
        try:
            while len(got) < count: got.append(s.recv(65535))
        except OSError: pass
    t = threading.Thread(target=rx); t.start()
    for i, m in enumerate(want):
        s.send(m)
        # Pace by bytes: default socket buffers hold only a few large datagrams.
        if size > 2000: time.sleep(size / 15e6)
        elif i % 8 == 7: time.sleep(0.002)
    t.join()
    good = len(set(got) & want); dup = len(got) - len(set(got)); bad = len(set(got) - want)
    print(f"udp size {size}: {good}/{count} returned, {dup} duplicated, {bad} corrupted")
    return good * 100 >= count * min_pct and bad == 0 and dup == 0

m, a = sys.argv[1], sys.argv[2:]
if m == "serve": serve(*[[int(p) for p in x.split(",") if p] for x in a])
elif m == "tcp": sys.exit(not tcp(a[0], int(a[1]), int(a[2]), int(a[3])))
elif m == "udp": sys.exit(not udp(a[0], int(a[1]), int(a[2]), int(a[3]), float(a[4])))
elif m == "refused":  # connection must be closed without data
    try:
        s = socket.create_connection((a[0], int(a[1])), 5); s.settimeout(12); s.sendall(b"x"); sys.exit(s.recv(1) != b"")
    except OSError: sys.exit(0)
elif m == "flows":  # N UDP flows, one datagram each way
    c = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(int(a[2]))]
    ok = 0
    for x in c: x.settimeout(3); x.connect((a[0], int(a[1]))); x.send(b"u" * 1000)
    for x in c:
        try: ok += len(x.recv(2000)) == 1000
        except OSError: pass
    print(f"{ok}/{len(c)} UDP flows answered", flush=True); time.sleep(float(a[3])); sys.exit(ok != len(c))
elif m == "hold":  # open N idle connections and keep them
    c = [socket.create_connection((a[0], int(a[1])), 20) for _ in range(int(a[2]))]
    for x in c: x.sendall(b"k")
    ok = 0
    for x in c: x.settimeout(20); ok += x.recv(1) == b"k"
    print(f"held {ok}/{len(c)}", flush=True); time.sleep(float(a[3])); sys.exit(ok != len(c))
