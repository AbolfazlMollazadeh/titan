"""Requests of fleet.sh: servers i1 (panel) and i2 in Iran, f1 and f2 abroad."""
import http.client, json, re, ssl, subprocess, sys, time, os, signal
W, PW, NS, stage = sys.argv[1:5]
HERE = os.path.dirname(os.path.abspath(__file__)); BIN = os.environ.get("TITAN_BIN", HERE + "/../target/release/titan")
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def ok(name, good, info=""): print(("PASS  " if good else "FAIL  ") + name + ("" if good else f" :: {str(info)[:int(os.environ.get("INFO","700"))]}"), flush=True); return good
class C:
    cookie = csrf = None
    def raw(s, method, p, body=None):
        c = http.client.HTTPSConnection("10.70.0.1", 9443, context=ctx, timeout=90); h = {"content-type": "application/json", "x-titan-csrf": s.csrf or ""}
        if s.cookie: h["cookie"] = s.cookie
        c.request(method, "/labpath1/api/" + p, None if body is None else json.dumps(body), h); r = c.getresponse(); d = r.read(); c.close(); return r, json.loads(d or b"null")
    def get(s, p): r, d = s.raw("GET", p); return d if r.status == 200 else {"error": d}
    def post(s, p, b=None): r, d = s.raw("POST", p, b or {}); return r.status, d
c = C(); r, d = c.raw("POST", "login", {"user": "admin", "password": PW}); assert r.status == 200, d
c.cookie, c.csrf = r.getheader("set-cookie").split(";")[0], d["csrf"]
def until(f, secs=20):
    end = time.time() + secs
    while time.time() < end:
        v = f()
        if v: return v
        time.sleep(.3)
state = lambda: c.get("state")
ids = {n["name"]: n["id"] for n in state()["nodes"]}; I2, F1, F2 = ids["Tehran 2"], ids["Frankfurt"], ids["Helsinki"]
tun = lambda key: next((t for t in state()["tunnels"] if t["id"] == key), None)
def run(ns, *a, timeout=40): return subprocess.run(["nsenter", f"--net=/run/netns/{NS}{ns}", *a], capture_output=True, text=True, timeout=timeout)
def cli(ns, *a): return subprocess.run(["nsenter", f"--net=/run/netns/{NS}{ns}", BIN, *a], capture_output=True, text=True, env={**os.environ, "TITAN_RUN": f"{W}/{ns}/run", "NO_COLOR": "1"}, timeout=40)
def names(ns): return [t["name"] for t in json.loads(cli(ns, "list", "--json").stdout)["tunnels"]]
def user(kind, ip, port): r = run("us", "python3", HERE + "/traffic.py", kind, ip, str(port), *(("2", "400000") if kind == "tcp" else ("40", "800", "100"))); return r.returncode == 0, r.stdout + r.stderr
def dev(ns, d="eth0"): return sum(int(open(f"/proc/{pid(ns)}/net/dev").read().split(d + ":")[1].split()[i]) for i in (0, 8))
def pid(ns): return open(f"{W}/{ns}/pid").read().strip()
def links(ns): return sorted(l.split(":")[1].strip().split("@")[0] for l in run(ns, "ip", "-o", "link").stdout.splitlines())
def job(limit=120):
    until(lambda: state()["job"], 3); until(lambda: not state()["job"], limit); return c.get(f"tests/{c.get('tests')[0]['id']}")

if stage == "base":
    s = state(); ok("roles are kept apart", {n["name"]: n["role"] for n in s["nodes"]} == {"Tehran 2": "iran", "Frankfurt": "foreign", "Helsinki": "foreign"}, s["nodes"])
    ok("host metrics with disk, swap and time", all(k in s["server"] for k in ("disk_total", "swap_total", "at")) and all("disk_total" in n["load"] for n in s["nodes"]), s["server"])
    n, d = c.post("nodes", {"name": "Bad", "role": "admin"}); ok("no other roles", n == 400, d)
    n, d = c.post("nodes", {"name": "Iran 3", "role": "iran"}); ok("codes for Iran servers are of their own kind", n == 200 and d["code"].startswith("titannode2_"), d)
    for a, b, why in ((F1, F2, "not an Iran"), (I2, I2, "not a foreign"), (0, 0, "choose a foreign"), (0, 99, "offline")):
        n, d = c.post("plan", {"iran": a, "node": b, "transport": "tcp"}); ok(f"servers {a}/{b} are refused", n == 400 and why in d["error"], d)
    n, p = c.post("plan", {"iran": I2, "node": F1, "transport": "tcp", "ports": ["8080=443/tcp"]})
    ok("a plan fills in name, port and addresses", n == 200 and p["ok"] and p["name"] == "tcp-1" and p["port"] == 7000 and p["iran"]["address"] == "10.70.0.2" and p["foreign"]["address"] == "10.70.0.3", p)
    ok("a listening service on the foreign server is expected", [x["listening"] for x in p["services"]] == [True], p["services"])
    ok("a plan creates nothing", names("i2") == names("f1") == [] and not state()["tunnels"])
    busy = subprocess.Popen(["nsenter", f"--net=/run/netns/{NS}i2", "python3", "-c", "import socket,time\ns=socket.socket();s.bind(('0.0.0.0',7000));s.listen()\nu=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.bind(('0.0.0.0',8080))\ntime.sleep(60)"]); time.sleep(.5)
    n, p = c.post("plan", {"iran": I2, "node": F1, "transport": "tcp", "port": 7000}); x = (p.get("problems") or [{}])[0]
    ok("a taken port names the server and offers five", not p["ok"] and x["field"] == "port" and x["server"] == "Tehran 2" and len(x["alternatives"]) == 5 and "TCP port 7000" in x["text"], p)
    n, q = c.post("plan", {"iran": I2, "node": F1, "transport": "tcp", "port": x["alternatives"][0]}); ok("an offered port is free", q["ok"], q)
    n, q = c.post("plan", {"iran": 0, "node": F1, "transport": "tcp", "port": 7000}); ok("the same port on the other Iran server is free", q["ok"], q)
    n, q = c.post("plan", {"iran": I2, "node": F1, "transport": "hekaton", "port": 7001, "ports": ["8080=443/both"]}); ok("a taken UDP port is told apart", not q["ok"] and "UDP port 8080" in q["problems"][0]["text"], q)
    n, q = c.post("tunnels", {"iran": I2, "node": F1, "transport": "tcp", "port": 7000}); ok("creating checks again", n == 400 and q["plan"]["problems"] and names("i2") == names("f1") == [], q)
    busy.kill(); busy.wait()
    n, d = c.post("plan", {"iran": 0, "node": F1, "transport": "tcp", "name": "Profile_1-long-name"}); ok("a profile name may have capitals and be long", d["ok"] and d["name"] == "Profile_1-long-name", d)
    n, d = c.post("plan", {"iran": 0, "node": F1, "transport": "tcp", "name": "bad name"}); ok("a bad name is a problem of that field", d["problems"][0]["field"] == "name", d)
    # A tunnel between two nodes must not touch the panel's server.
    n, d = c.post("tunnels", {"iran": I2, "node": F1, "transport": "hekaton", "name": "far1", "ports": ["8080=443/tcp", "5300=5353/udp"]}); K = f"far1@{I2}"
    ok("reverse tunnel between two nodes", n == 200 and d["id"] == K, d)
    t = until(lambda: (lambda t: t if t and t["state"] == "connected" and t["far"] else None)(tun(K))); ok("it connects and shows both ends", t and t["iran"]["name"] == "Tehran 2" and t["node"]["name"] == "Frankfurt", tun(K))
    ok("nothing of it on the panel's server", names("i1") == [] and names("i2") == ["far1"] == names("f1"))
    a = dev("i1"); g, o = user("tcp", "10.70.0.2", 8080); ok("a user reaches the service", g, o); b = dev("i1")
    ok("and the traffic does not pass the panel", b - a < 500_000, b - a)
    g, o = user("udp", "10.70.0.2", 5300); ok("UDP with another target port", g, o)
    n, d = c.post("ports", {"tunnel": K, "changes": [{"do": "add", "name": "web2", "ports": "8081=8443/tcp"}]}); ok("add a port on a remote Iran server", n == 200, d)
    g, o = user("tcp", "10.70.0.2", 8081); ok("it works", g, o)
    n, d = c.post("ports/check", {"tunnel": K, "ports": "8081=8443/tcp"}); ok("the check sees that it is taken", n == 200 and d["ports"][0]["free"] is False and len(d["alternatives"]) == 5 and d["services"][0]["listening"], d)
    r = tun(K)["rules"]; n, d = c.post("ports", {"tunnel": K, "changes": [{"do": "edit", "id": r[1]["id"], "enabled": False}]}); ok("switch a port off", n == 200 and until(lambda: tun(K)["rules"][1]["enabled"] is False), d)
    # Direct tunnels: only those this kernel can carry without modules.
    n, d = c.post("tunnels", {"iran": I2, "node": F2, "transport": "udp", "name": "dir1", "ports": ["8090=443/tcp", "5390=5353/udp"]}); K2 = f"dir1@{I2}"; ok("direct tunnel between two nodes", n == 200, d)
    t = until(lambda: (lambda t: t if t and t["state"] == "connected" and t["far"] else None)(tun(K2)), 25); ok("it connects", t, tun(K2))
    before = tun(K2)["rx"]; g, o = user("tcp", "10.70.0.2", 8090); ok("a user reaches the service through the direct tunnel", g, o)
    ok("counted inside the tunnel", until(lambda: tun(K2)["rx"] - before > 100_000), (before, tun(K2)["rx"]))
    g, o = user("udp", "10.70.0.2", 5390); ok("UDP through the direct tunnel", g, o)
    n, d = c.post("tunnels", {"iran": 0, "node": F2, "transport": "udp", "name": "dir1"}); ok("the same name from another Iran server is refused where it clashes", n == 400 and "Helsinki" in d["error"], d)
    s = state(); ok("fleet traffic counts every tunnel once", abs(s["rx"] - sum(t["rx"] for t in s["tunnels"])) < 1000 and s["host"]["rx"] == 0, (s["rx"], [t["rx"] for t in s["tunnels"]], s["host"]))
    n, d = c.post("mtu", {"tunnel": K2}); r = job()["result"]; ok("MTU check of a direct tunnel", r and r.get("conclusive") and r["recommended"] == r["current"], r)
    n, d = c.post(f"tunnels/{K2.replace('@','%40')}/mtu", {"mtu": 1300}); ok("apply an MTU on both ends", n == 200 and d["verified"], d)
    ok("both ends have it", all(json.loads(cli(x, "status", "dir1", "--json").stdout)["status"]["mtu"] == 1300 for x in ("i2", "f2")))
    n, d = c.post(f"tunnels/{K2}/mtu", {"mtu": 1490}); ok("an MTU that does not fit is taken back", n == 400 and "back" in d["error"] and all(json.loads(cli(x, "status", "dir1", "--json").stdout)["status"]["mtu"] == 1300 for x in ("i2", "f2")), d)
    n, d = c.post("speed", {"tunnel": K2, "megabytes": 7, "seconds": 2}); look = until(lambda: ((state()["job"] or {}).get("live") or {}).get("download"), 15); r = job()["result"]; ok("speed test of a tunnel in use", r["summary"]["download_mbps"] and r["proof"]["tunnel_received"] > 0, r)
    ok("live values while it runs", look and look["mbps"] > 0 and look["bytes"] > 0, look); ok("an old byte limit has no effect", r["download"]["complete"] and r["upload"]["complete"] and r["payload_bytes"] > 7_000_000, r)
    for bad in (0, 301, 2000): n, d = c.post("speed", {"tunnel": K2, "seconds": bad}); ok(f"{bad} seconds are refused", n == 400, d)
    n, d = c.post("mtu", {"iran": 0, "node": F1}); r = job()["result"]; ok("path below the tunnels", r["iran"]["path_mtu"] == 1500 == r["foreign"]["path_mtu"], r)
    for k in (K, K2): n, d = c.post(f"tunnels/{k}/delete"); ok(f"delete {k}", n == 200, d)
    ok("nothing left", until(lambda: not state()["tunnels"]) and all(names(x) == [] for x in ("i1", "i2", "f1", "f2")))

if stage == "balance":
    for f, t, name, more in ((F1, "tcp", "one", {"mode": "strong"}), (F2, "ws", "two", {})): n, d = c.post("tunnels", {"iran": I2, "node": f, "transport": t, "name": name, **more}); ok(f"tunnel {name}", n == 200, d)
    ok("both connect", until(lambda: all((tun(f"{x}@{I2}") or {}).get("state") == "connected" for x in ("one", "two")))); ok("the mode is shown", tun(f"one@{I2}")["mode"] == "strong")
    n, d = c.post("tunnels", {"iran": I2, "node": F1, "transport": "udp", "name": "bad", "mode": "max"}); ok("a mode of the other family is refused", n == 400, d)
    spec = lambda **m: {"iran": I2, "new": True, "spec": {"name": "bal", "enabled": True, "listen": "8600=443/tcp", "strategy": "round", "members": [{"tunnel": "one", "weight": 1}, {"tunnel": "two", "weight": 1}], **m}}; bal = lambda: next(iter(state()["balancers"]), None)
    n, d = c.post("balancers", spec(members=[{"tunnel": "nobody", "weight": 1}])); ok("an unknown tunnel is refused", n == 400, d); n, d = c.post("balancers", spec(listen="70000")); ok("a wrong port is refused", n == 400, d)
    n, d = c.post("balancers", spec()); ok("balancer on an additional Iran server", n == 200, d); n, d = c.post("balancers", spec()); ok("the same name twice is refused", n == 400, d); ok("it is ready", until(lambda: bal() and bal()["state"] == "ready"), bal())
    g, o = user("tcp", "10.70.0.2", 8600); ok("users pass", g, o); ok("both tunnels were used", until(lambda: all(m["total"] >= 1 for m in bal()["members"])), bal())
    n, d = c.post(f"tunnels/one@{I2}/delete"); ok("a tunnel in a balancer is not deleted", n == 400 and "bal" in d["error"], d); d = c.get(f"tunnels/one@{I2}/users"); ok("limit of users", "users" in d["iran"] and "links" in d["foreign"], d)
    c.post(f"tunnels/one@{I2}/stop"); ok("one tunnel stopped: degraded", until(lambda: bal()["state"] == "degraded"), bal()); g, o = user("tcp", "10.70.0.2", 8600); ok("users still pass", g, o)
    n, d = c.post(f"balancers/{bal()['id']}/delete"); ok("deleted", n == 200 and until(lambda: not state()["balancers"]), d); ok("its port is closed", not user("tcp", "10.70.0.2", 8600)[0])
    for x in ("one", "two"): c.post(f"tunnels/{x}@{I2}/delete")
if stage == "compare":
    CAN = {"udp", "icmp", "tcp", "wss", "hekaton", "rawtcp", "vipicmp", "vipipip", "vipudp", "viptcp", "vipgre", "vipbip", "fusion"}
    n, d = c.post("tunnels", {"iran": I2, "node": F1, "transport": "icmp", "name": "inuse", "ports": ["8070=443/tcp"]}); K = f"inuse@{I2}"; ok("a tunnel in use beside the test", n == 200, d); until(lambda: tun(K) and tun(K)["state"] == "connected")
    n, d = c.post("compare", {"iran": I2, "node": F1, "dry": True}); nine = [t["id"] for t in d["transports"]]
    ok("every method is listed, in order", nine == ["ip.udp", "ip.esp", "ip.ipip", "ip.gre", "ip.rawtcp", "ip.icmp", "reverse.tcp", "reverse.ws", "reverse.hekaton", "ip.spoof", "ip.ah", "ip.etherip", "ip.l2tp", "ip.6in4", "ip.sctp", "ip.dccp", "ip.ipcomp", "ip.udplite", "ip.hip", "ip.mpls", "ip.fusion", "vip.udp", "vip.tcp", "vip.icmp", "vip.gre", "vip.ipip", "vip.bip"] and all(t["status"] == "waiting" or t["reason"] for t in d["transports"]), nine); ok("the duration is known before, and there is no byte limit", d["plan"]["seconds"] > 0 and not {"bytes", "limit"} & set(d["plan"]), d["plan"])
    ok("a dry run starts nothing", state()["job"] is None)
    L = {x: links(x) for x in ("i2", "f1")}; routes = run("i2", "ip", "route").stdout
    n, d = c.post("compare", {"iran": I2, "node": F1, "seconds": 2}); ok("the comparison starts", n == 200, d)
    q = c.post("compare", {"iran": 0, "node": F2, "transports": ["tcp"], "seconds": 2}); ok("a second one waits for its turn", q[0] == 200 and q[1].get("queued"), q)
    ok("progress is shown", until(lambda: (state()["job"] or {}).get("current"), 15)); x = until(lambda: next((t for t in (state()["job"] or {}).get("transports", []) if (t.get("live") or {}).get("download")), None), 15); ok("live values of the protocol in work", x and x["status"] == "running" and x["stage"] == "testing" and x["live"]["download"]["mbps"] > 0, x); ok("temporary tunnels are not shown as tunnels", [t["name"] for t in state()["tunnels"]] == ["inuse"])
    g, o = user("tcp", "10.70.0.2", 8070); ok("the tunnel in use goes on meanwhile", g, o)
    done1 = d["id"]; until(lambda: c.get(f"tests/{done1}")["state"] != "running", 420); j = c.get(f"tests/{done1}"); r = j["result"]; T = {t["transport"]: t for t in r["transports"]}
    for t in r["transports"]: m = t.get("summary") or {}; print("INFO ", t["transport"], t["status"], t["reason"][:160], *(f"{k}={m[k]:.1f}" for k in ("download_mbps", "upload_mbps", "rtt_p50_ms") if m.get(k)), "score", t.get("score"))
    good = [t for t in T.values() if t["status"] == "ok"]; ok("everything this kernel can do was measured", {t["transport"] for t in good} == CAN, {k: (v["status"], v["reason"]) for k, v in T.items()})
    ok("what cannot run here is apart, with a reason", r["unavailable"] == [] and len(T) == len(CAN), r["unavailable"]); ok("one connection alone in both directions", all(t["summary"]["single_mbps"] and t["summary"]["single_upload_mbps"] for t in good), good); ok("the foreign server counted the same traffic", all(x["proof"]["foreign_sent"] >= x["download"]["window_bytes"] for t in good for x in t["rounds"])); ok("variant and samples of every result", all(t["variant"] and t["summary"]["samples"] > 5 and t["summary"]["peak_download_mbps"] >= t["summary"]["download_mbps"] * .9 for t in good), [(t["transport"], t.get("variant"), t["summary"].get("samples")) for t in good])
    ok("every round is proven inside its tunnel and by the right server", all(x["proof"]["endpoint"].startswith(f"node-{F1}-") and x["proof"]["tunnel_received"] >= x["download"]["bytes"] * .9 and x["cleaned"] for t in good for x in t["rounds"]), [x["proof"] for t in good for x in t["rounds"]])
    A = r["awards"]; ok("awards belong to the best numbers", all(A[k]["winners"] for k in A) and max(good, key=lambda t: t["summary"]["download_mbps"])["transport"] in A["download"]["winners"], A)
    ok("results carry pair, time and coverage", r["pair"]["iran"]["name"] == "Tehran 2" and r["finished"] and r["coverage"]["all"] == len(CAN) and r["coverage"]["available"] == len(T) == r["plan"]["steps"] and r["used_bytes"] > 0, (r["coverage"], r["used_bytes"], r["plan"]))
    ok("the one that waited runs by itself", until(lambda: not state()["job"] and c.get("tests")[0]["id"] > done1 and c.get("tests")[0]["state"] == "done", 60), c.get("tests")[0]); ok("only the one that was chosen is in it", [t["transport"] for t in c.get("tests")[0]["result"]["transports"]] == ["tcp"])
    ok("nothing is left behind", links("i2") == L["i2"] and links("f1") == L["f1"] and run("i2", "ip", "route").stdout == routes and names("i2") == ["inuse"] == names("f1"), (links("i2"), names("i2")))
    json.dump(j, open(W + "/x/compare.json", "w"), indent=1)
    best = A["overall"]["winners"][0]; n, d = c.post("tunnels", {"iran": I2, "node": F1, "transport": best, "name": "winner"}); ok("create a tunnel from the result", n == 200 and until(lambda: (tun(f"winner@{I2}") or {}).get("state") == "connected"), d)
    for k in (K, f"winner@{I2}"): c.post(f"tunnels/{k}/delete")

if stage == "paths":
    A = {"iran": 0, "node": F1, "transports": ["tcp"], "seconds": 2}
    n, d = c.post("compare", {**A, "also": [[0, x] for x in range(100, 130)]}); ok("too many paths are refused", n == 400 and state()["job"] is None, d)
    n, d = c.post("compare", {**A, "also": [[I2, F1], [0, F1], [999, F2], [I2, F2]]}); ok("a run over several paths starts", n == 200, d); first = d["id"]
    most = 0; subjects = []
    def watch():
        global most
        l = [t for t in c.get("tests") if t["kind"] == "compare"]; most = max(most, sum(t["state"] == "running" for t in l)); j = state()["job"]
        if j and j["subject"] not in subjects: subjects.append(j["subject"])
        return len(l) == 4 and most and all(t["state"] != "running" for t in l)
    ok("the run ends", until(watch, 120)); l = sorted((t for t in c.get("tests") if t["kind"] == "compare"), key=lambda t: t["id"])
    ok("one path at a time, in the chosen order, each once", most == 1 and [(t["result"]["pair"]["iran"]["id"], t["result"]["pair"]["foreign"]["id"]) for t in l] == [(0, F1), (I2, F1), (999, F2), (I2, F2)], (most, [(t["id"], t["subject"]) for t in l]))
    ok("only what was chosen is in a result", all([x["transport"] for x in t["result"]["transports"]] == ["tcp"] for t in l if t["state"] == "done")); ok("all belong to the same run", {t["result"]["run"] for t in l} == {first} and all(len(t["result"]["paths"]) == 4 for t in l), [t["result"].get("run") for t in l])
    ok("a path that does not exist fails with a reason, the others go on", [t["state"] for t in l] == ["done", "done", "failed", "done"] and l[2]["result"]["error"], [(t["state"], t["result"].get("error")) for t in l])
    ok("nothing is left behind", all(names(x) == [] for x in ("i1", "i2", "f1", "f2")))
    n, d = c.post("compare", {**A, "also": [[I2, F1], [I2, F2]]}); until(lambda: (state()["job"] or {}).get("current"), 20); n, d = c.post("tests/cancel"); ok("cancel", n == 200, d)
    ok("cancelling ends the paths that wait, too", until(lambda: state()["job"] is None, 20) and not until(lambda: state()["job"], 4) and len([t for t in c.get("tests") if t["kind"] == "compare"]) == 5 and c.get("tests")[0]["state"] == "cancelled", [(t["id"], t["state"]) for t in c.get("tests")])
    ok("a new test can start after it", c.post("compare", A)[0] == 200); job(60)

if stage == "failures":
    n, d = c.post("compare", {"iran": I2, "node": F2, "transports": ["tcp", "udp", "ws"], "full": True, "seconds": 2}); ok("start", n == 200, d)
    until(lambda: (state()["job"] or {}).get("done", 0) >= 1, 40); n, d = c.post("tests/cancel"); ok("cancel", n == 200, d)
    ok("it ends soon", until(lambda: state()["job"] is None, 15)); j = c.get(f"tests/{c.get('tests')[0]['id']}")
    ok("a cancelled test keeps what it has", j["state"] == "cancelled" and j["result"]["cancelled"] and not j["result"]["coverage"]["complete"], j); ok("and leaves nothing", names("i2") == names("f2") == [])
    # Agent of the foreign server dies in the middle.
    n, d = c.post("compare", {"iran": I2, "node": F2, "transports": ["tcp", "udp"], "seconds": 2}); until(lambda: names("f2"), 20)
    os.kill(int(open(f"{W}/f2/apid").read()), signal.SIGKILL); r = job(150)["result"]; T = {t["transport"]: t for t in r["transports"]}
    ok("an agent that fails is a failure, not a result", T["udp"]["status"] == T["tcp"]["status"] == "failed" and T["tcp"]["reason"] or any(T[x]["status"] == "failed" for x in ("tcp", "udp")), T)
    ok("no winner without a measurement", all(not r["awards"][k]["winners"] for k in r["awards"]) or any(T[x]["status"] == "ok" for x in ("tcp", "udp")), r["awards"])
    ok("the Iran half is removed at once", names("i2") == [], names("i2")); ok("the other half by itself", until(lambda: names("f2") == [], 110), names("f2"))
    n, d = c.post("plan", {"iran": 0, "node": F2, "transport": "tcp"}); ok("offline is unknown, not free", n == 400 and "offline" in d["error"], d)
    n, d = c.post("tunnels", {"iran": I2, "node": F1, "transport": "tcp", "name": "keep"}); K = f"keep@{I2}"; until(lambda: (tun(K) or {}).get("state") == "connected")
    os.kill(int(open(f"{W}/i2/apid").read()), signal.SIGKILL); t = until(lambda: (lambda t: t if t and t["state"] == "unknown" else None)(tun(K)), 60)
    ok("a tunnel of an absent Iran server is unknown, with the time of the last look", t and t["stale"] and t["loss"] is None and t["rx_rate"] is None, tun(K))

if stage == "link":
    # Direct tunnels made by hand on the servers: the panel has never heard of them.
    def make(near, far, ip_n, ip_f, net, a, b, kind="icmp"):
        r = [cli(near, "create", "--name", a, "--role", "iran", "--transport", kind, "--remote", ip_f, "--address", f"10.99.{net}.1/30", "--peer-address", f"10.99.{net}.2", "--key", str(70 + net)),
             cli(far, "create", "--name", b, "--role", "foreign", "--transport", kind, "--remote", ip_n, "--address", f"10.99.{net}.2/30", "--peer-address", f"10.99.{net}.1", "--key", str(70 + net))]
        return all(x.returncode == 0 for x in r) or [x.stdout + x.stderr for x in r]
    up = lambda k: until(lambda: (tun(k) or {}).get("state") == "connected", 25)
    r = make("i1", "f1", "10.70.0.1", "10.70.0.3", 1, "old", "old"); ok("a direct tunnel made by hand, same name", r is True, r)
    r = make("i2", "f2", "10.70.0.2", "10.70.0.4", 2, "near", "other-name", "icmp"); ok("one of a remote Iran server, with different names", r is True, r)
    # The same inner addresses once more on the wrong node, not connected to anything.
    r = cli("f2", "create", "--name", "decoy", "--role", "foreign", "--transport", "icmp", "--remote", "10.70.0.9", "--address", "10.99.1.2/30", "--peer-address", "10.99.1.1", "--key", "71"); ok("a decoy with the same addresses on another node", r.returncode == 0, r.stdout + r.stderr)
    K, K2 = "old", f"near@{I2}"; ok("both are connected", up(K) and up(K2), (tun(K), tun(K2)))
    ok("the panel finds the right nodes by itself", until(lambda: (tun(K).get("node") or {}).get("id") == F1 and (tun(K2).get("node") or {}).get("id") == F2 and tun(K)["far"] and tun(K2)["far"], 30), (tun(K), tun(K2)))
    for k in (K, K2): n, d = c.post("speed", {"tunnel": k, "megabytes": 100, "seconds": 2}); r = job()["result"] if n == 200 else d; ok(f"speed test of {k}", n == 200 and (r.get("summary") or {}).get("download_mbps"), r)
    n, d = c.post(f"tunnels/{K}/link", {"node": F2}); ok("the wrong node is refused, although its tunnel looks right", n == 400 and "does not lead" in d["error"] and tun(K)["node"]["id"] == F1, d)
    n, d = c.post(f"tunnels/{K}/link", {"node": F1}); ok("linking the right node by hand", n == 200 and d["verified"], d)
    n, d = c.post(f"tunnels/{K}/link", {"node": I2}); ok("an Iran server is refused", n == 400, d)
    # Linking while it is down needs a confirmation, and says that it is not verified.
    cli("i1", "stop", "old"); until(lambda: tun(K)["state"] != "connected"); n, d = c.post(f"tunnels/{K}/link", {"node": F1}); ok("not connected: asks first", n == 409, (n, d))
    n, d = c.post(f"tunnels/{K}/link", {"node": F1, "confirm": True}); ok("and says that it is not verified", n == 200 and not d["verified"], d); cli("i1", "start", "old")

# Two lines like real ones, so that the right answer is known: takes about ten minutes, not part of "all".
if stage == "find":
    def line(ns, *netem): return run(ns, "tc", "qdisc", "replace", "dev", "eth0", "root", "netem", *netem, "limit", "2000")
    r = [line(x, "delay", "35ms", "loss", "0.5%", "rate", "40mbit") for x in ("f1", "i2")]
    ok("a long line with loss and little speed", all(x.returncode == 0 for x in r), r[0].stderr)
    run("f1", "nft", "add table inet bad; add chain inet bad in { type filter hook input priority 0; }; add chain inet bad out { type filter hook output priority 0; }; add rule inet bad in iifname eth0 meta l4proto udp drop; add rule inet bad out oifname eth0 meta l4proto udp drop")
    n, d = c.post("compare", {"iran": I2, "node": F1, "goal": "everyday"}); ok("the search starts", n == 200, d)
    t = job(1500); v = t["result"]; a = v["advice"]; x = {k["id"]: k for k in v["transports"]}
    for k in sorted(v["transports"], key=lambda k: -(k["score"] or 0)): m = k.get("summary") or {}; print("     ", k["id"], k["status"], k["score"], "again" if k.get("finalist") else "", *(m.get(q) and round(m[q], 1) for q in ("download_mbps", "single_mbps", "upload_mbps", "rtt_p50_ms", "cpu_percent")))
    print("     ", json.dumps(a["reasons"]), a["fallback"], [o["id"] for o in a["others"]])
    ok("what is blocked is never recommended", x["ip.udp"]["status"] == x["vip.udp"]["status"] == "failed" and a["best"] and not {"ip.udp", "vip.udp"} & {a["best"]["id"], *a["fallback"], *(o["id"] for o in a["others"])}, a)
    ok("and it is named", any("TITAN UDP" in r and "VIP UDP" in r for r in a["reasons"]), a["reasons"])
    ok("the numbers are those of the line", 60 < x[a["best"]["id"]]["summary"]["rtt_p50_ms"] < 200 and x[a["best"]["id"]]["summary"]["download_mbps"] < 42, x[a["best"]["id"]]["summary"])
    ok("the winner has the most points of those tried again", x[a["best"]["id"]]["score"] == max(k["score"] or 0 for k in x.values() if k.get("finalist")), a)
    i = a["best"]["install"]; vip = a["best"]["id"].startswith("vip."); s = [[k, w] for k, w in i["settings"].items()]
    n, d = c.post("tunnels", {"iran": I2, "node": F1, "transport": i["method"], "name": "best1", **({"mode": i["mode"]} if i["mode"] else {}), **({"server": i["server"]} if i["server"] else {}), **({"iran_settings": s, "foreign_settings": s} if vip else {}), "ports": ["8080=443/tcp"]})
    ok("it can be made as it was tested", n == 200, d); ok("and connects on this line", until(lambda: (tun(f"best1@{I2}") or {}).get("state") == "connected", 60), tun(f"best1@{I2}"))
    c.post(f"tunnels/best1@{I2}/delete"); run("f1", "nft", "delete", "table", "inet", "bad"); ok("nothing is left", until(lambda: names("i2") == names("f1") == [], 20))
if stage == "mixed":
    # One server still runs the version before.
    V = {n["name"]: n["api"] for n in state()["nodes"]}; print("INFO ", V); ok("...one of them runs the older release", any("hekaton.8" not in str(n) for n in state()["nodes"]), V)
    old = next(n for n in state()["nodes"] if n["id"] == F1); ok("the older node is online and its tunnels are still read", old["online"], old)
    for kind in ("tcp", "ip.udp", "reverse.hekaton"):
        n, d = c.post("tunnels", {"iran": I2, "node": F1, "transport": kind, "name": "m1", "ports": ["8100=443/tcp"]})
        ok(f"{kind}: refused with 'Upgrade required' and the name of the node", n == 400 and d["error"].startswith("Upgrade required: Frankfurt"), d)
    n, d = c.post("compare", {"iran": I2, "node": F1, "transports": ["tcp", "icmp"], "seconds": 2}); ok("a comparison too", n == 400 and "Upgrade required" in d["error"], d)
    ok("nothing was left on either server", not [t for t in state()["tunnels"] if t["name"] == "m1"], state()["tunnels"])
    F2 = next(n["id"] for n in state()["nodes"] if n["name"] == "Helsinki")
    n, d = c.post("tunnels", {"iran": I2, "node": F2, "transport": "reverse.hekaton", "name": "m2", "ports": ["8101=443/tcp"]})
    ok("the other nodes are not affected", n == 200 and until(lambda: (tun(f"m2@{I2}") or {}).get("state") == "connected"), d); ok("...carries users", *user("tcp", "10.70.0.2", 8101))

if stage == "ip":
    q = lambda k: k.replace("@", "%40")
    ok("info, health, catalog and license", c.get("info")["program"] == "TITAN TUNNEL" and c.get("health")["ok"] and len(c.get("catalog")["methods"]) == 16 and c.get("license")["required"] is False)
    R1 = {"iran": I2, "node": F1, "transport": "reverse.tcp", "name": "slow1", "port": 7411}; p1 = c.post("plan", R1)[1]; time.sleep(1.3); ok("the same plan a second later is the same", p1["ok"] and p1["generation"] == c.post("plan", R1)[1]["generation"], p1)
    n, d = c.post("plan", {"iran": 0, "node": F1, "transport": "ip.rawtcp"}); ok("Raw TCP is planned under its own name, on a TCP port", n == 200 and d["ok"] and d["transport"] == "rawtcp" and d["port"], d)
    n, d = c.post("tunnels", {"iran": 0, "node": F1, "transport": "ip.rawtcp", "name": "rawtcp1", "ports": ["8111=443/tcp"]}); ok("Raw TCP connects", n == 200 and until(lambda: (tun("rawtcp1") or {}).get("state") == "connected"), d); ok("...and carries users", *user("tcp", "10.70.0.1", 8111)); c.post(f"tunnels/{q('rawtcp1')}/delete")
    for old in ("quic", "eoip", "tcpmux"): n, d = c.post("tunnels", {"iran": 0, "node": F1, "transport": old}); ok(f"{old} cannot be made any more", n == 400 and "older versions" in d["error"], d)
    W1 = {"iran": I2, "node": F1, "transport": "ip.udp", "name": "Prof_A", "ports": ["8100=443/tcp", "5310=5353/udp"], "mode": "throughput-gaming", "server": "iran", "operation": "op-1", "iran_settings": [["mtu", "1380"], ["workers", "2"]], "foreign_settings": [["mtu", "1380"]]}
    n, p = c.post("plan", W1); ok("the plan shows what each engine would really use", n == 200 and p["ok"] and p["effective"]["iran"]["effective"] and p["server"] == "iran" and p["generation"], p); print("INFO ", p["effective"]["iran"].get("effective"))
    n, d = c.post("plan", {**W1, "iran_settings": [["mtu", "100"]]}); ok("a value out of range is refused with the server that said so", n == 200 and not d["ok"] and d["problems"][0]["server"] == "Tehran 2", d.get("problems"))
    n, d = c.post("tunnels", {**W1, "generation": "older"}); ok("a plan that has changed is shown again first", n == 400 and d["plan"], d)
    n, d = c.post("tunnels", {**W1, "generation": p["generation"]}); K = f"Prof_A@{I2}"; ok("created with roles and settings", n == 200 and d["id"] == K, d)
    n, e = c.post("tunnels", {**W1, "generation": p["generation"]}); ok("the same operation again makes no second tunnel", n == 200 and e == d and names("i2") == ["Prof_A"], e)
    t = until(lambda: (lambda t: t if t and t["state"] == "connected" and t["far"] and t["phase"] == "connected" else None)(tun(K)), 25); ok("connected after data has passed", t, tun(K)); S = dict(t["settings"]); F = dict(t["far"]["settings"])
    ok("the values are what was asked for", S["mtu"] == F["mtu"] == "1380" and S["workers"] == "2" and S["mode"] == F["mode"] == "throughput-gaming" and S["role"] == "server" and F["role"] == "client", (S, F))
    ok("users get in", user("tcp", "10.70.0.2", 8100)[0] and user("udp", "10.70.0.2", 5310)[0])
    n, d = c.post(f"tunnels/{q(K)}/edit", {"here": [["role", "client"]]}); ok("roles swap on both ends", n == 200 and until(lambda: (lambda t: t["state"] == "connected" and t["far"] and t["side"] == "client" and t["far"]["side"] == "server")(tun(K)), 25), (d, tun(K)))
    n, d = c.post(f"tunnels/{q(K)}/pool", {"end": "iran", "add": "10.70.0.2"}); ok("a source address of the server itself", n == 200, d); n, d = c.post(f"tunnels/{q(K)}/pool", {"end": "iran", "add": "10.70.0.99"}); ok("an address it does not have is refused", n == 400, d)
    time.sleep(2.5); until(lambda: tun(K)["phase"] == "connected", 15); n, d = c.post(f"tunnels/{q(K)}/ping", {"count": 5}); ok("ping", n == 200 and d["received"] == 5 if "received" in d else n == 200, d)
    n, d = c.post(f"tunnels/{q(K)}/iperf", {"seconds": 1, "down": True}); ok("iperf3 between the ends", n == 200 and d["mbps"] > 0, d)
    n, d = c.post(f"tunnels/{q(K)}/boot", {"on": False}); ok("start at boot off, still running", n == 200 and until(lambda: tun(K)["enabled"] is False) and tun(K)["state"] == "connected", d); c.post(f"tunnels/{q(K)}/boot", {"on": True})
    n, d = c.post(f"tunnels/{q(K)}/stop", {"once": True}); ok("stop now, start at boot stays", n == 200 and until(lambda: tun(K)["state"] == "stopped") and tun(K)["enabled"] is True, tun(K)); c.post(f"tunnels/{q(K)}/start", {"once": True}); until(lambda: tun(K)["state"] == "connected")
    n, d = c.post(f"tunnels/{q(K)}/delete"); ok("deleted on both", n == 200 and until(lambda: names("i2") == names("f1") == []), d)
    v = c.get(f"servers/{F1}/system"); ok("system of a node", "forwarding" in v and len(v["profiles"]) == 3 and "services" in v, v); n, d = c.post(f"servers/{F1}/system", {"do": "preview", "profile": "fast"}); ok("preview of a profile", n == 200 and d["rows"], d)
    n, d = c.post(f"servers/{F1}/system", {"do": "service", "unit": "ssh", "action": "stop"}); ok("no other units", n == 400, d); n, d = c.post(f"servers/{F1}/system", {"do": "run", "cmd": "id"}); ok("no other requests", n == 400, d)
    ok("change log of a node", isinstance(c.get(f"servers/{F1}/audit"), list), c.get(f"servers/{F1}/audit"))
    # From one method to another, and back.
    n, d = c.post("tunnels", {"iran": I2, "node": F1, "transport": "tcp", "name": "was", "ports": ["8110=443/tcp"]}); K = f"was@{I2}"; ok("a tunnel to replace", n == 200 and until(lambda: (tun(K) or {}).get("state") == "connected"), d); ok("it carries users", *user("tcp", "10.70.0.2", 8110))
    n, d = c.post(f"tunnels/{q(K)}/migrate", {"to": "ip.udp", "dry": True}); ok("a preview changes nothing", n == 200 and d["ok"] and d["migration"]["rules"][0]["ports"] == "8110=443/tcp" and names("i2") == ["was"], d)
    n, d = c.post(f"tunnels/{q(K)}/migrate", {"to": "ip.udp"}); N = f"was-new@{I2}"; ok("moved", n == 200 and d["id"] == N, d); ok("users get in through the new one", *user("tcp", "10.70.0.2", 8110))
    t = until(lambda: (lambda t: t if t and t["replaced"] == K else None)(tun(N))); ok("the old one is stopped and kept", t and tun(K)["state"] == "stopped" and tun(K)["rules"], (tun(N), tun(K)))
    n, d = c.post(f"tunnels/{q(N)}/go-back"); ok("back again", n == 200 and until(lambda: tun(K)["state"] == "connected" and tun(N)["state"] == "stopped"), d); ok("users get in through the old one", *user("tcp", "10.70.0.2", 8110))
    os.kill(int(open(f"{W}/f1/apid").read()), signal.SIGSTOP); n, d = c.post(f"tunnels/{q(K)}/migrate", {"to": "ip.icmp", "name": "x3"}); os.kill(int(open(f"{W}/f1/apid").read()), signal.SIGCONT); ok("a node that does not answer: nothing is moved", n == 400 and user("tcp", "10.70.0.2", 8110)[0], d)
    for k in (K, N): c.post(f"tunnels/{q(k)}/delete")
if stage == "narrow":
    # Large packets vanish between Helsinki and the panel without a word, small ones pass: a common fault of long paths.
    for x in ("i1", "f2"):
        for a in (("ip", "link", "set", "eth0", "gso_max_segs", "1"), ("ethtool", "-K", "eth0", "gro", "off", "gso", "off", "tso", "off")): run(x, *a)
    for x, src in (("i1", "10.70.0.4"), ("f2", "10.70.0.1")): r = run(x, "iptables", "-t", "raw", "-A", "PREROUTING", "-s", src, "-p", "tcp", "-m", "length", "--length", "1401:", "-j", "DROP"); ok("the line loses large packets", r.returncode == 0, r.stderr)
    P_ = os.environ.get("PROBING")
    if P_:
        for x in ("i1", "f2"): r = run(x, "sysctl", "-w", "net.ipv4.tcp_mtu_probing=1"); print(r.stdout, r.stderr)
    until(lambda: any(n["name"] == "Helsinki" and n["online"] for n in state()["nodes"]), 10)
    t = time.time(); n, d = c.post("compare", {"iran": 0, "node": F2, "dry": True}); s = time.time() - t
    ok("the servers of a new tunnel are asked all the same", n == 200 and s < 8, (n, round(s, 1), d if n != 200 else len(json.dumps(d))))
    t = time.time(); n, d = c.post("plan", {"iran": 0, "node": F2, "transport": "rawtcp"}); ok("and the tunnel is planned", n == 200 and time.time() - t < 8, (n, round(time.time() - t, 1), d))
    # A removed node goes on calling. Its server must still be able to fetch the command.
    e = {**os.environ, "TITAN_CONFIG": f"{W}/x/ghost/tunnels", "TITAN_RUN": f"{W}/x/ghost"}; os.makedirs(e["TITAN_CONFIG"], exist_ok=True)
    AG = os.path.dirname(BIN) + "/titan-agent"; ns = ["nsenter", f"--net=/run/netns/{NS}f1"]; d = c.post("nodes", {"name": "Ghost"})[1]
    r = subprocess.run([*ns, AG, "join", "-", "--no-start"], input="titan node join " + d["code"] + "\n", capture_output=True, text=True, env=e); ok("the whole command is taken as the code", r.returncode == 0, r.stderr)
    d = c.post("nodes", {"name": "Ghost"})[1]; url = re.search(r"https://\S+/join/\S+", d["command"])[0]
    for i in range(8):
        a = subprocess.Popen([*ns, AG, "run"], env=e, stderr=subprocess.DEVNULL); time.sleep(.7); a.kill(); a.wait()
    seen = subprocess.run(f"grep -c 'Node refused' {W}/i1/plog", shell=True, capture_output=True, text=True).stdout.strip()
    r = run("f1", "curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", url); ok("a node that is refused again and again locks nobody out", int(seen) >= 6 and r.stdout == "200", (seen, r.stdout))
    print("answer of the node:", len(json.dumps(c.get(f"servers/{F2}/capabilities"))), "bytes")
