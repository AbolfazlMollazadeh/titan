"""Small client of the panel for pair.sh: pair_api.py HOST PORT PATH PASSWORD ACTION ..."""
import http.client, json, ssl, sys, time
host, port, base, pw, act, *a = sys.argv[1:]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
cookie = csrf = ""
def call(method, p, body=None):
    global cookie, csrf
    c = http.client.HTTPSConnection(host, int(port), context=ctx, timeout=90)
    h = {"cookie": cookie, "x-titan-csrf": csrf} | ({"content-type": "application/json"} if method == "POST" else {})
    c.request(method, f"/{base}/api/{p}", json.dumps(body or {}) if method == "POST" else None, h); r = c.getresponse(); d = json.loads(r.read() or b"null")
    if p == "login" and r.status == 200: cookie = r.getheader("set-cookie").split(";")[0]; csrf = d["csrf"]
    return r.status, d
print("login", call("POST", "login", {"user": "admin", "password": pw})[0])
state = lambda: call("GET", "state")[1]
def wait(f, s=60):
    end = time.time() + s
    while time.time() < end:
        v = f()
        if v: return v
        time.sleep(1)
if act == "tunnel":
    kind, name = a[:2]; b = {"transport": kind, "node": 1, "name": name}
    if len(a) > 2: b |= {"port": int(a[2]), "ports": a[3:]}
    print(call("POST", "tunnels", b))
    t = wait(lambda: next((t for t in state()["tunnels"] if t["name"] == name and t["state"] == "connected"), None)); print("connected" if t else [t for t in state()["tunnels"] if t["name"] == name])
elif act == "ports":
    r = call("POST", "ports", {"tunnel": a[0], "changes": [{"do": "add", "ports": p} for p in a[1:]]}); print("ok" if r[0] == 200 else "refused", *r)
elif act == "speed":
    r = call("POST", "speed", {"tunnel": a[0], "megabytes": 100, "seconds": 3}); t = wait(lambda: next((t for t in call("GET", "tests")[1][:1] if t["state"] != "running"), None)); s = ((t or {}).get("result") or {}).get("summary") or {}
    print("measured" if r[0] == 200 and s.get("download_mbps") else "bad", r, s.get("download_mbps"), s.get("upload_mbps"), (t or {}).get("result", {}).get("error"))
elif act == "node":
    t = wait(lambda: next((t for t in state()["tunnels"] if t["name"] == a[0] and t["node"]), None)); print(f"node {t['node']['name']}" if t else "no node")
elif act == "accel":
    print(call("POST", "accel", {"on": a[0] == "on"}), call("POST", "nodes/1/accel", {"on": a[0] == "on"})); time.sleep(12)
    s = [next(i["state"] for i in call("GET", q)[1]["items"] if i["id"] == "accelerator") for q in ("compat", "compat?node=1")]
    print(s[0] if s[0] == s[1] else f"different: {[x.lower() for x in s]}", call("GET", "compat")[1]["items"])
elif act == "bench":
    r = call("POST", "bench", {"tunnel": a[0], "seconds": 3}); t = wait(lambda: next((t for t in call("GET", "tests")[1][:1] if t["state"] != "running"), None))
    print("ok" if t and t["state"] == "done" and t["result"]["to_foreign"]["mbps"] > 0 else "bad", r, json.dumps(t)[:300])
elif act == "compare":
    r = call("POST", "compare", {"iran": 0, "node": 1}); print(r)
    t = wait(lambda: next((t for t in call("GET", "tests")[1][:1] if t["state"] != "running"), None), 900); d = call("GET", f"tests/{t['id']}")[1]
    json.dump(d, open("/root/comparison.json", "w"), indent=1)
    for x in d["result"]["transports"]: print(x["transport"], x["status"], x["reason"], json.dumps(x.get("summary")))
    c = d["result"]["coverage"]; print("measured" if c["measured"] + c["partial"] >= 1 and c["measured"] == c["available"] else "INCOMPLETE", c)
elif act == "state": print(json.dumps(state(), indent=1))
