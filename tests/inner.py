"""Echo service and client on inner addresses: TCP 2 MB and UDP datagrams, payload checked."""
import hashlib, os, socket, sys, threading
mode, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
if mode == "serve":
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((host, port))
    def udp():
        while True:
            d, a = u.recvfrom(65535); u.sendto(d, a)
    threading.Thread(target=udp, daemon=True).start()
    l = socket.create_server((host, port))
    def one(c):
        h = hashlib.sha256(); n = 0
        while n < 2_000_000:
            d = c.recv(65536)
            if not d: return
            h.update(d); n += len(d)
        c.sendall(h.digest()); c.close()
    while True:
        c, _ = l.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
elif mode == "tcp":
    d = os.urandom(2_000_000); s = socket.create_connection((host, port), 5); s.settimeout(10); s.sendall(d)
    r = b""
    while len(r) < 32:
        x = s.recv(32); assert x; r += x
    assert r == hashlib.sha256(d).digest()
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((host, port)); s.settimeout(1); ok = 0
    for n in [1, 100, 1200, 1400, 3000, 8000] * 5:
        d = os.urandom(n); s.send(d)
        try: ok += s.recv(65535) == d
        except TimeoutError: pass
    assert ok >= 28, ok
