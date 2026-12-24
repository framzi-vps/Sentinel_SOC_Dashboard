"""End-to-end check of an installed copy, on any OS: start the dashboard, log in, look for alerts, stop it.
  python tests/smoke.py demo     the demo, with real alerts from the generator
  python tests/smoke.py live     the live dashboard starts and its modules load (uses this folder's data/)"""
import http.cookiejar, json, os, sys, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import soc, simulate

demo = sys.argv[1:] != ["live"]
s = soc.Server(demo=demo)
if s.process(): sys.exit(f"{s.name} is already running; stop it first")
web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
get = lambda p: web.open(s.url.replace("localhost", "127.0.0.1") + p, timeout=10).read().decode("utf-8")
opened = []
soc.webbrowser.open = opened.append
try:
    if demo: assert simulate.main(["--types", "ssh,login,bandwidth", "--every", "2", "--count", "12"]) == 0
    else: assert s.start(); s.open()
    get(opened[0][len(s.url):])
    page = get("/"); assert "SENTINEL" in page and ("DEMO MODE" in page) == demo
    if demo:
        want, end = {"ssh_bruteforce", "local_auth_bruteforce", "bandwidth_spike"}, time.time() + 150
        while True:
            got = {a["rule"] for a in json.loads(get("/api/alerts"))}
            if want <= got: break
            assert time.time() < end, f"missing alerts: {want - got}"
            time.sleep(2)
        print("alerts:", ", ".join(sorted(got)))
    else: time.sleep(12)
    health = json.loads(get("/api/health"))
    for name, h in health.items(): print(f"  {'ok ' if h['ok'] else 'off'} {name}: {h['detail']}")
    assert not any("load failed" in h["detail"] or "start failed" in h["detail"] for h in health.values())
    if demo: assert all(h["ok"] for n, h in health.items() if n != "intel.reputation")   # no feeds in a fresh copy
    else: assert health["collectors.connections"]["ok"]
finally:
    s.stop()
assert not s.process(); print("SMOKE OK:", "demo" if demo else "live")
