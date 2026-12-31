#!/usr/bin/env python3
"""One request to an engine's control socket. usage: ctl.py SOCKET JSON [EXPRESSION on d]"""
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(120); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n")
b = b""
while not b.endswith(b"\n"):
    x = s.recv(65536)
    if not x: break
    b += x
r = json.loads(b)
if not r["ok"]: print("error:", r["error"]); sys.exit(1)
d = r["data"]
if len(sys.argv) > 3:
    v = eval(sys.argv[3]); print(v if isinstance(v, str) else json.dumps(v)); sys.exit(v is False)
print(json.dumps(d))
