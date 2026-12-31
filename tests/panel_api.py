"""Requests a browser (or an attacker) could send to the panel. Stages are run by panel.sh."""
import http.client, json, ssl, sys, time, socket
W, PW, stage = sys.argv[1:4]
HOST, PORT, BASE = "10.60.0.1", 9443, "/labpath1"
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def ok(name, good, info=""): print(("PASS  " if good else "FAIL  ") + name + ("" if good else f" :: {str(info)[:400]}"), flush=True)
class C:
    def __init__(s): s.cookie = s.csrf = None
    def raw(s, method, path, body=None, head=None, timeout=60):
        c = http.client.HTTPSConnection(HOST, PORT, context=ctx, timeout=timeout); h = dict(head or {})
        if s.cookie and "cookie" not in h: h["cookie"] = s.cookie
        if body is not None and "content-type" not in h: h["content-type"] = "application/json"
        c.request(method, path, body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode(), h); r = c.getresponse(); d = r.read(); c.close()
        return r, d
    def get(s, p): r, d = s.raw("GET", f"{BASE}/api/{p}"); return r.status, json.loads(d or b"null")
    def post(s, p, b=None): r, d = s.raw("POST", f"{BASE}/api/{p}", b if b is not None else {}, {"x-titan-csrf": s.csrf or ""}); return r.status, json.loads(d or b"null")
    def login(s, pw=PW, user="admin"):
        r, d = s.raw("POST", f"{BASE}/api/login", {"user": user, "password": pw})
        if r.status == 200: s.cookie = r.getheader("set-cookie").split(";")[0]; s.csrf = json.loads(d)["csrf"]
        return r, json.loads(d)
def until(f, secs=15):
    end = time.time() + secs
    while time.time() < end:
        v = f()
        if v: return v
        time.sleep(.3)
c = C()
if stage == "one":
    r, d = c.raw("GET", "/"); ok("address without the secret path answers 404", r.status == 404 and not d)
    r, d = c.raw("GET", "/labpath2/"); ok("wrong secret path answers 404", r.status == 404 and not d)
    r, d = c.raw("GET", BASE + "/"); csp = r.getheader("content-security-policy") or ""
    ok("sign-in page with strict headers", r.status == 200 and b"TITAN" in d and "script-src 'self'" in csp and r.getheader("x-frame-options") == "DENY", r.getheaders())
    for f in ("app.js", "app.css", "sans.woff2", "mono.woff2", "icon.svg"): ok(f"asset {f}", c.raw("GET", f"{BASE}/{f}")[0].status == 200)
    ok("path tricks answer 404", all(c.raw("GET", BASE + p)[0].status == 404 for p in ("/../etc/passwd", "/%2e%2e/panel.toml", "//app.js", "/app.js/x")))
    s = socket.create_connection((HOST, PORT), 5); s.sendall(b"GET /labpath1/ HTTP/1.1\r\nHost: x\r\n\r\n"); s.settimeout(3)
    try: d = s.recv(100)
    except OSError: d = b""
    ok("no plain HTTP", b"HTTP" not in d, d)
    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); old.check_hostname = False; old.verify_mode = ssl.CERT_NONE; old.maximum_version = ssl.TLSVersion.TLSv1_2
    try: old.wrap_socket(socket.create_connection((HOST, PORT), 5)); ok("TLS below 1.3 is refused", False)
    except (ssl.SSLError, OSError): ok("TLS below 1.3 is refused", True)
    ok("API needs a session", c.get("state")[0] == 401 and c.post("tunnels")[0] == 401 and c.get("export?format=csv")[0] == 401)
    r, d = c.login("wrong"); r2, d2 = c.login(PW, "nobody"); ok("wrong name and wrong password look the same", r.status == r2.status == 401 and d == d2, (d, d2))
    r, d = c.login(); sc = r.getheader("set-cookie") or ""
    ok("sign-in", r.status == 200, d); ok("cookie is protected", all(x in sc for x in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/labpath1/")), sc)
    ok("the cookie alone does not change anything (CSRF)", c.raw("POST", f"{BASE}/api/nodes", {"name": "x"})[0].status == 403)
    ok("another site cannot send requests", c.raw("POST", f"{BASE}/api/nodes", {"name": "x"}, {"x-titan-csrf": c.csrf, "origin": "https://evil.example"})[0].status == 403)
    ok("form posts are refused", c.raw("POST", f"{BASE}/api/nodes", b"name=x", {"x-titan-csrf": c.csrf, "content-type": "application/x-www-form-urlencoded"})[0].status == 415)
    # The panel stops reading; depending on the moment the client sees the answer or a closed connection.
    try: big = c.raw("POST", f"{BASE}/api/nodes", b'"' + b"x" * 400_000 + b'"', {"x-titan-csrf": c.csrf})[0].status
    except (BrokenPipeError, ConnectionResetError, ssl.SSLError): big = 400
    ok("large bodies are refused", big == 400, big)
    ok("unknown requests answer 404", c.post("exec", {"command": "id"})[0] == 404 and c.get("nope")[0] == 404)
    for bad in ("a;reboot", "$(id)", "x\ny", "", "a" * 40): ok(f"node name {bad[:12]!r} is refused", c.post("nodes", {"name": bad})[0] == 400)
    n, d = c.post("nodes", {"name": "Frankfurt 1"}); ok("join command", n == 200 and d["command"].startswith("curl -fsSk --pinnedpubkey 'sha256//") and d["packages"] == ["amd64"], d)
    open(W + "/x/code", "w").write(d["code"]); url = d["command"].split("https://10.50.0.1:9443")[1].split(" ")[0]
    r, s = c.raw("GET", url, head={"cookie": ""}); ok("join script", r.status == 200 and b"SUM=" in s and d["code"].encode() in s and b"@" not in s.replace(b"$@", b""), s[:300])
    open(W + "/x/join.sh", "wb").write(s)
    r, s = c.raw("GET", url + "/amd64.tar.gz", head={"cookie": ""}); ok("node package", s == b"package\n", s)
    ok("only packages", all(c.raw("GET", url + x)[0].status == 404 for x in ("/arm64.tar.gz", "/../../panel.toml", "/x")) and c.raw("GET", "/join/abc")[0].status == 404)
    e = C(); codes = []
    # the four misses above count too
    for _ in range(4): codes.append(e.login("wrong")[0].status)
    ok("attempts are limited", codes[-1] == 429, codes)
    ok("even with the right password", e.login()[0].status == 429)
    ok("an open session goes on", c.get("me")[0] == 200)
    n, d = c.post("logout"); ok("sign-out ends the session", n == 200 and c.get("state")[0] == 401)
else:
    # Sessions through the command line are not possible: wait until the address may try again.
    r, d = until(lambda: (lambda x: x if x[0].status == 200 else None)(c.login()), 45) or c.login(); ok(f"sign-in ({stage})", r.status == 200, d)
    state = lambda: c.get("state")[1]
    node = lambda: state()["nodes"][0]
    tun = lambda n: next((t for t in state()["tunnels"] if t["name"] == n), None)
if stage == "two":
    x = until(lambda: node() if node()["online"] and node().get("engine") and node()["accel"] else None); ok("node reports its system", x and x["info"]["kernel"] and x["load"]["memory_total"] > 0 and x["engine"]["version"], x)
    ok("kernel report of both", c.get("compat")[1]["items"] and c.get("compat?node=1")[1]["items"])
    n, d = c.post("tunnels", {"transport": "hekaton", "node": 1, "name": "t1", "port": 7000, "ports": ["8080=443/tcp"]}); ok("create a tunnel on both servers", n == 200, d)
    t = until(lambda: tun("t1") if (tun("t1") or {}).get("state") == "connected" and tun("t1")["far"] else None); ok("it connects", t, tun("t1"))
    ok("its node is known", t and t["node"]["name"] == "Frankfurt 1" and t["rules"][0]["health"] in ("ready", "working"), t)
    n, d = c.post("tunnels", {"transport": "tcp", "node": 1, "port": 7000, "ports": []}); ok("a taken tunnel port is refused", n == 400, d)
    n, d = c.post("tunnels", {"transport": "tcp", "node": 1, "port": 9443, "ports": []}); ok("the port of the panel is refused", n == 400 and "panel" in d["error"], d)
    n, d = c.post("tunnels", {"transport": "tcp", "node": 1, "name": "x;id", "port": 7001}); ok("a bad name is refused", n == 400, d)
    n, d = c.post("tunnels", {"transport": "tcp", "node": 1, "port": 7001, "cmd": "id"}); ok("unknown fields are refused", n == 400, d)
    P = lambda ch, **k: c.post("ports", {"tunnel": "t1", "changes": ch, **k})
    n, d = P([{"do": "add", "name": "Web", "ports": "8081=8443/tcp", "description": "second"}]); ok("add a port", n == 200 and d["note"] is None, d)
    ok("the node allows exactly the used ports", until(lambda: sorted(tun("t1")["far"]["allow_ports"].split(",")) == ["443", "8443"]), tun("t1")["far"])
    n, d = P([{"do": "add", "name": "DB", "ports": "3307=3306/tcp"}]); ok("a sensitive port needs a confirmation", n == 409 and "MySQL" in d["error"], d)
    ok("and nothing has changed", len(tun("t1")["rules"]) == 2)
    n, d = P([{"do": "add", "name": "DB", "ports": "3307=3306/tcp"}], confirm=True); ok("with it the port opens", n == 200, d)
    n, d = P([{"do": "add", "name": "a", "ports": "8090=443/tcp"}, {"do": "add", "name": "b", "ports": "8081=1/tcp"}]); ok("a conflict changes nothing at all", n == 400 and until(lambda: len(tun("t1")["rules"]) == 3), d)
    n, d = P([{"do": "add", "name": "p", "ports": "9443=443/tcp"}]); ok("the panel's port cannot be forwarded", n == 400, d)
    ids = {r["name"]: r["id"] for r in tun("t1")["rules"]}
    n, d = P([{"do": "edit", "id": ids["Web"], "enabled": False}, {"do": "delete", "id": ids["DB"]}]); ok("bulk change", n == 200, d)
    ok("shown at once", until(lambda: [r["enabled"] for r in tun("t1")["rules"]] == [True, False], 5), tun("t1")["rules"])
    ok("the node forgets what is unused", until(lambda: tun("t1")["far"]["allow_ports"] == "443"), tun("t1")["far"])
    n, d = c.post("tunnels/t1/edit", {"here": [["max_connections", "5000"]], "node": [["connections", "6"]]}); ok("edit both halves", n == 200, d)
    ok("both changed", until(lambda: ["connections", "6"] in tun("t1")["far"]["settings"] and ["max_connections", "5000"] in tun("t1")["settings"]), tun("t1"))
    n, d = c.post("tunnels/t1/edit", {"here": [["max_connections", "6000"]], "node": [["connections", "abc"]]}); ok("a refusal by the node takes this side back", n == 400 and ["max_connections", "5000"] in tun("t1")["settings"], d)
    n, d = c.post("tunnels", {"transport": "gre", "node": 1, "name": "g1"}); print("SKIP  direct tunnel: not in this kernel") if "does not support" in str(d) else ok("create a direct tunnel", n == 200, d)
    if n == 200: ok("it connects as well", until(lambda: tun("g1")["state"] == "connected", 25), tun("g1"))
    if n == 200: n, d = c.post("tunnels/g1/delete"); ok("delete it on both", n == 200 and until(lambda: not tun("g1") and not node()["orphans"]), (d, node()["orphans"]))
    for a in ("stop", "start", "restart"): n, d = c.post(f"tunnels/t1/{a}"); ok(a, n == 200, d)
    ok("connected again", until(lambda: tun("t1")["state"] == "connected", 25), tun("t1"))
    n, d = c.post("tunnels/none/stop"); ok("unknown tunnel", n == 400, d)
elif stage == "offline":
    ok("node is shown offline", until(lambda: not node()["online"], 60))
    n, d = c.post("ports", {"tunnel": "t1", "changes": [{"do": "add", "name": "Late", "ports": "8444=8443/tcp"}]}); ok("ports can be changed while the node is offline", n == 200 and "offline" in (d["note"] or ""), d)
    n, d = c.post("tunnels", {"transport": "tcp", "node": 1, "port": 7005}); ok("a new tunnel needs the node", n == 400 and "offline" in d["error"], d)
    n, d = c.post("tunnels/t1/delete"); ok("deleting half a tunnel needs a confirmation", n == 409 and tun("t1"), d)
elif stage == "three":
    ok("change made with the CLI is shown", any(r["name"] == "FromCLI" for r in tun("t1")["rules"]))
    n, d = c.post("bench", {"tunnel": "t1", "seconds": 2}); ok("bandwidth test starts", n == 200, d)
    ok("only one test at a time", c.post("diagnose")[0] == 400)
    t = until(lambda: next((t for t in c.get("tests")[1] if t["state"] != "running"), None), 40); ok("and reports", t and t["state"] == "done" and t["result"]["to_foreign"]["mbps"] > 0, t)
    n, d = c.post("compare", {"iran": 0, "node": 1, "goal": "gaming", "dry": True}); f = d["find"]
    ok("best tunnel: hardware of both servers, encrypted protocols only", n == 200 and len(f["facts"]) == 2 and all(x["cpus"] >= 1 and x["memory_total"] > 0 and x["hardware_known"] for x in f["facts"]) and all(x["encrypted"] for x in d["transports"] if x["status"] == "waiting") and d["plan"]["profile"] == "gaming", d)
    n, d = c.post("compare", {"iran": 0, "node": 1, "goal": "gaming", "dry": True, "transports": ["ip.udp"]}); ok("best tunnel: always among all", n == 400, d)
    n, d = c.post("compare", {"iran": 0, "node": 1, "goal": "best", "dry": True}); ok("best tunnel: an unknown purpose is refused", n == 400, d)
    n, d = c.post("diagnose", {"node": 1}); t = until(lambda: (lambda t: t if t["state"] == "done" else None)(c.get("tests")[1][0]), 20); ok("load check on the node", n == 200 and t and "findings" in t["result"], t)
    n, d = c.post("observations", {"hours": 25}); ok("observation is bounded", n == 400); n, d = c.post("observations", {"hours": 24, "note": "lab"}); ok("start observation", n == 200 and c.post("observations", {"hours": 1})[0] == 400, d)
    h = c.get("history?scope=tunnel:t1&minutes=5")[1]; i = h["columns"].index("rx_bytes"); ok("history", len(h["points"]) >= 2 and sum(p[i] or 0 for p in h["points"]) > 0, h["points"][:3])
    r, d = c.raw("GET", f"{BASE}/api/export?format=csv&hours=1"); ok("export CSV", r.status == 200 and d.count(b"\n") > 5 and "attachment" in r.getheader("content-disposition"), d[:200])
    r, d = c.raw("GET", f"{BASE}/api/export?format=json&observation=1"); ok("export JSON", r.status == 200 and "summary" in json.loads(d), d[:200])
    ok("end observation", c.post("observations", {"stop": True})[0] == 200 and c.get("observations")[1][0]["running"] is False)
    for s in ("events", "audit", "engine", "tunnel&name=t1", "node&name=1", "node-tunnel&name=t1"): n, d = c.get("logs?source=" + s); ok(f"log {s}", n == 200 and d, d)
    a = json.dumps(c.get("logs?source=audit")[1]); ok("audit names sign-ins, failures and changes", all(x in a for x in ("wrong user name", "sign-in", "ports", "node joined")) and PW not in a, a[:300])
    ok("no key or token in the state", not any(x in json.dumps(state()) for x in ("titan1_", "titannode1_", '"secret"', "PRIVATE")))
    n, d = c.post("nodes/1/rename", {"name": "Falkenstein"}); ok("rename", n == 200 and until(lambda: node()["name"] == "Falkenstein"))
    e = C(); e.login(); ok("end the other sessions", c.post("sessions/end-others")[0] == 200 and e.get("me")[0] == 401 and c.get("me")[0] == 200)
    n, d = c.post("nodes/1/remove"); ok("a used node is not removed by accident", n == 409, d)
    n, d = c.post("nodes/1/revoke"); ok("revoke", n == 200 and until(lambda: not node()["online"], 5) , d); time.sleep(3); ok("it stays out", not node()["online"])
    n, d = c.post("tunnels/t1/delete", {"force": True}); ok("delete with a confirmation", n == 200 and until(lambda: not tun("t1")), d)
    n, d = c.post("password", {"old": "nope", "new": "Another-pass-1"}); ok("a new password needs the present one", n == 400)
    n, d = c.post("password", {"old": PW, "new": "Another-pass-1"}); ok("change password", n == 200 and c.get("me")[0] == 401); ok("sign in with the new one", c.login("Another-pass-1")[0].status == 200)
