"""A small SOCKS5 proxy with UDP ASSOCIATE for tests: socks.py ADDRESS PORT USER PASSWORD"""
import socket, struct, sys, threading
host, port, user, pw = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode(), sys.argv[4].encode()
def rd(c, n):
    b = b""
    while len(b) < n:
        x = c.recv(n - len(b))
        if not x: raise EOFError
        b += x
    return b
def one(c):
    v, n = rd(c, 2); m = rd(c, n)
    if 2 not in m: c.sendall(b"\5\xff"); return
    c.sendall(b"\5\2"); _, n = rd(c, 2); u = rd(c, n); p = rd(c, rd(c, 1)[0])
    if (u, p) != (user, pw): c.sendall(b"\1\1"); return
    c.sendall(b"\1\0"); h = rd(c, 10)
    if h[1] != 3: c.sendall(b"\5\7\0\1" + bytes(6)); return
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((host, 0)); o = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); o.bind((host, 0))
    for x in (s, o): x.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    c.sendall(b"\5\0\0\1" + socket.inet_aton(host) + struct.pack(">H", s.getsockname()[1])); cl = [None]
    def up():
        while True:
            d, a = s.recvfrom(65535)
            if d[:4] == b"\0\0\0\1": cl[0] = a; o.sendto(d[10:], (socket.inet_ntoa(d[4:8]), struct.unpack(">H", d[8:10])[0]))
    def down():
        while True:
            d, a = o.recvfrom(65535)
            if cl[0]: s.sendto(b"\0\0\0\1" + socket.inet_aton(a[0]) + struct.pack(">H", a[1]) + d, cl[0])
    for f in (up, down): threading.Thread(target=f, daemon=True).start()
    print("relay", flush=True)
    while c.recv(100): pass
def safe(c):
    try: one(c)
    except Exception as e: print(e, flush=True)
    c.close()
l = socket.create_server((host, port))
while True:
    c, _ = l.accept(); threading.Thread(target=safe, args=(c,), daemon=True).start()
