# The panel in WebKitGTK through WebKitWebDriver, with the standard library only.
# usage: webkit.py URL PASSWORD OUTDIR
import base64, json, os, subprocess, sys, time, urllib.request
URL, PW, OUT = sys.argv[1:4]
bad = 0
def ok(name, good, info=""):
    global bad
    print(f"{'PASS' if good else 'FAIL'}  {name}{'' if good else ' :: ' + str(info)[:500]}", flush=True)
    bad += not good
env = dict(os.environ, DISPLAY=":77", WEBKIT_DISABLE_COMPOSITING_MODE="1", GDK_BACKEND="x11", LIBGL_ALWAYS_SOFTWARE="1", WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS="1", NO_AT_BRIDGE="1")
x = subprocess.Popen(["Xvfb", ":77", "-screen", "0", "1600x1100x24", "-nolisten", "tcp"], stderr=subprocess.DEVNULL)
w = subprocess.Popen(["WebKitWebDriver", "--port=4477"], env=env, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def call(method, path, body=None):
    r = urllib.request.Request("http://127.0.0.1:4477" + path, None if body is None else json.dumps(body).encode(), {"Content-Type": "application/json"}, method=method)
    try: return json.load(opener.open(r, timeout=60))["value"]
    except urllib.error.HTTPError as e: raise RuntimeError(e.read().decode()[:400])
try:
    time.sleep(1.5)
    s = call("POST", "/session", {"capabilities": {"alwaysMatch": {"acceptInsecureCerts": True, "webkitgtk:browserOptions": {"args": ["--automation", "--full-screen"], "binary": subprocess.getoutput("ls /usr/lib/*/webkit2gtk-4.*/MiniBrowser | tail -1")}}}})
    S = "/session/" + s["sessionId"]; caps = s["capabilities"]
    print("INFO ", caps["browserName"], caps["browserVersion"], flush=True)
    js = lambda code, *a: call("POST", S + "/execute/sync", {"script": code, "args": list(a)})
    def wait(code, secs=15):
        end = time.time() + secs
        while time.time() < end:
            v = js("return " + code)
            if v: return v
            time.sleep(.2)
        raise RuntimeError("waited for " + code)
    def shot(name):
        open(f"{OUT}/webkit-{name}.png", "wb").write(base64.b64decode(call("GET", S + "/screenshot")))
    def click(sel, text=""):
        wait("[...document.querySelectorAll(arguments[0])]" if False else f"[...document.querySelectorAll({json.dumps(sel)})].some(e => e.textContent.includes({json.dumps(text)}))")
        e = js("const e = [...document.querySelectorAll(arguments[0])].find(e => e.textContent.includes(arguments[1])); e.scrollIntoView({ block: 'center', behavior: 'instant' }); return e", sel, text)
        time.sleep(.15)
        call("POST", f"{S}/element/{list(e.values())[0]}/click", {})
    def typ(sel, text):
        e = js("return document.querySelector(arguments[0])", sel); i = list(e.values())[0]
        call("POST", f"{S}/element/{i}/clear", {}); call("POST", f"{S}/element/{i}/value", {"text": text})
    def step(name, f):
        try: r = f(); ok(name, r in (None, True), r)
        except Exception as e: ok(name, False, e); shot("FAIL-" + "".join(c if c.isalnum() else "-" for c in name))
    size = lambda a, b: call("POST", S + "/window/rect", {"width": a, "height": b})
    call("POST", S + "/url", {"url": URL}); wait("document.querySelector('form')")
    js("window.errs = []; addEventListener('error', e => errs.push(e.message)); addEventListener('unhandledrejection', e => errs.push(String(e.reason)))")
    size(1440, 900); time.sleep(.6); shot("login")
    def signin(): typ("[name=user]", "admin"); typ("[name=password]", PW); click("form .btn"); wait("document.querySelector('.pulse')")
    step("sign in", signin)
    def wizard():
        N = lambda: click("dialog .df .btn.p"); P = lambda t: click("dialog .pick label", t)
        click(".quick .btn", "New tunnel"); click("[data-f='reverse']"); time.sleep(.2); N(); wait("document.querySelector('[data-m=\"reverse.hekaton\"]:not(:disabled)')"); click("[data-m='reverse.hekaton']"); time.sleep(.3); N(); time.sleep(.3); P("Tehran 2"); P("Frankfurt"); N(); time.sleep(.6); P("Strong"); N(); wait("document.querySelector('dialog .okt')"); N(); wait("document.querySelector('[name=ports]')")
        typ("[name=ports]", "8080=443/tcp, 5300=5353/udp"); time.sleep(.6); wait("document.querySelector('dialog .okt')"); shot("wizard"); N(); wait("document.querySelector('.sum')"); N(); wait("document.querySelector('.launch [data-met]')", 20); shot("connected"); N(); wait("!document.querySelector('dialog')"); wait("[...document.querySelectorAll('.dh .sub1')].some(e => e.textContent.includes('Connected'))", 20)
    step("a tunnel with the wizard", wizard)
    step("drawing: colours and fonts", lambda: js("const l = e => Number(getComputedStyle(e).backgroundColor.match(/\\d+/)[0]); return l(document.body) < 20 && [...document.fonts].some(f => f.status === 'loaded') && !!document.querySelector('canvas.fib, canvas')"))
    pages = ["dashboard", "tunnels", "ports", "nodes", "tests", "traffic", "diagnostics", "logs", "services", "license", "settings"]
    for a, b in ((360, 740), (390, 844), (430, 932), (768, 1000), (1440, 900)):
        wide, tiny = [], []
        size(a, b); time.sleep(.5); root = "window"
        if js("return innerWidth") != a: ok(f"{a}px: window", False, js("return innerWidth")); continue
        for pg in pages:
            js(f"{root}.location.hash = arguments[0]", pg); time.sleep(.45); wait("!document.querySelector('.ghost')")
            r = js(f"const w = {root}, d = w.document; if (!d.querySelector('main h1')) return [999, ['no heading']]; return [d.documentElement.scrollWidth - w.innerWidth, w.innerWidth < 900 ? [...d.querySelectorAll('main button, main .inp, .top button, .dock a')].filter(e => {{ const r = e.getBoundingClientRect(); return r.height && r.height + (e.matches('.sw') ? 18 : 0) < 43.5 && !e.closest('[inert]') && w.getComputedStyle(e).visibility !== 'hidden'; }}).map(e => e.className + ':' + e.textContent.slice(0, 20)) : []]")
            if r[0] > 0: wide.append(f"{pg}+{r[0]}")
            tiny += [f"{pg}/{t}" for t in r[1]]
            if pg in ("dashboard", "tunnels", "tests"): shot(f"{a}-{pg}")
        ok(f"{a}px: nothing wider than the page, touch targets", not wide and not tiny, f"{wide} {sorted(set(tiny))}")
        if a < 900:
            def dock():
                q = "const r = document.querySelector('.dock').getBoundingClientRect(); return [Math.round(innerHeight - r.bottom), r.left >= 0 && r.right <= innerWidth]"
                js("location.hash = 'dashboard'"); time.sleep(.4); one = js(q); js("scrollTo(0, 600)"); time.sleep(.3); two = js(q); shot(f"{a}-scrolled")
                js("document.querySelector('[aria-label=More]').click()"); time.sleep(.3); shot(f"{a}-menu"); m = js("const r = document.querySelector('.menu').getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth && r.top >= 0"); js("closeMenu()")
                return one == [10, True] and two == [10, True] and m or [one, two, m]
            step(f"{a}px: bar at the bottom and the menu", dock)
    ok("no script error", not js("return errs"), js("return errs"))
finally:
    w.terminate(); x.terminate()
sys.exit(bool(bad))
