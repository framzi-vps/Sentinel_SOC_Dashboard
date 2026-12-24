"""Demo generator. Loaded by core/registry.py only when SENTINEL_DEMO=1, so it can never write to the live database.
It creates an hour of normal history, then ordinary background activity plus a random chosen scenario at random intervals.
Options come from demo-data/demo.json (written by simulate.py) and are re-read when the file changes."""
import json, logging, os, random, threading, time
from core import config, db, registry
from detectors import bandwidth
from . import scenarios as S

if not config.DEMO: raise RuntimeError("the simulator only runs in demo mode (start it with: soc demo)")
log = logging.getLogger("simulator")
NAME = "simulator.engine"
OPTS_FILE = os.path.join(config.DATA, "demo.json")
DEFAULTS = {"types": sorted(S.SCENARIOS), "every": [10, 30], "count": 0, "seed": None, "id": ""}
TICK = 3.0
_state = {"fired": 0, "last": None, "errors": 0, "detail": "starting"}
_started = False


class Control:
    """What a scenario may change besides storing events."""
    def __init__(self): self._boost = None

    def boost(self, flow, bps, seconds): self._boost = (flow, bps, time.time() + seconds)

    def rates(self, r):
        up, down = r.uniform(20e3, 90e3), r.uniform(80e3, 400e3)
        if self._boost and time.time() < self._boost[2]:
            level = self._boost[1] * r.uniform(0.9, 1.1)
            if self._boost[0] == "upload": up = level
            else: down = level
        return up, down


def options():
    try:
        with open(OPTS_FILE, encoding="utf-8") as f: o = {**DEFAULTS, **json.load(f)}
    except (OSError, ValueError): o = dict(DEFAULTS)
    o["types"] = [t for t in o["types"] if t in S.SCENARIOS] or DEFAULTS["types"]
    return o


def _normal(r, ts=None, publish=True):
    """One harmless everyday event."""
    ts, u = ts or time.time(), r.choice(S.USERS)
    kind = r.choice(["conn", "conn", "conn", "dns", "dns", "dns", "login", "sudo"])
    d = {"simulated": True}
    if kind == "conn":
        p, ip = r.choice(["browser", "mail", "updater-ui", "editor"]), f"198.51.100.{r.randint(1, 30)}"
        db.insert_event("connections", "conn_new", publish=publish, ts=ts, direction="out", src_ip=S.HOST_IP, src_port=r.randint(40000, 60000),
                        dst_ip=ip, dst_port=443, proto="tcp", process=p, pid=r.randint(2000, 9000), user=u, summary=f"{p} → {ip}:443",
                        data={**d, "exe": f"/usr/bin/{p}", "country": r.choice(["CA", "US", "DE", "NL"])})
    elif kind == "dns":
        dom = r.choice(["www", "mail", "docs", "cdn", "news"]) + "." + r.choice(["intranet", "weather", "shop", "school"]) + ".example"
        db.insert_event("dns", "dns_query", publish=publish, ts=ts, direction="out", src_ip=S.HOST_IP, domain=dom, process="browser",
                        summary=f"{dom} (NOERROR)", data={**d, "qtype": "A", "rcode": "NOERROR"})
    elif kind == "login":
        db.insert_event("auth", "login_success", publish=publish, ts=ts, direction="local", user=u, summary=f"{u} logged in (lightdm)",
                        data={**d, "service": "lightdm"})
    else:                                             # never published: "first sudo use" belongs to the account scenario
        db.insert_event("auth", "sudo", publish=False, ts=ts, direction="local", user=u, summary=f"{u} ran as root: /usr/bin/apt update",
                        data={**d, "service": "sudo", "command": "/usr/bin/apt update", "target_user": "root", "tty": "pts/0"})


def _metrics(up, down, r, ts):
    db.record_metric("net.bytes_sent", up, {"ifaces": ["demo0"]}, ts=ts)
    db.record_metric("net.bytes_recv", down, {"ifaces": ["demo0"]}, ts=ts)
    db.record_metric("net.conn_count", r.randint(20, 45), ts=ts)
    return bandwidth.observe(up, down, ts)


def _history(r, ctl):
    now = time.time()
    if not db.query_metrics("net.bytes_sent", since=now - 3600, limit=1):
        for _ in range(150): _normal(r, ts=now - r.uniform(60, 3600), publish=False)
        for i in range(120, 11, -1): _metrics(*ctl.rates(r), r, now - i * 30)
    bandwidth.reset()                                 # learn the normal level afresh in short demo windows
    for i in range(30, 0, -1): _metrics(*ctl.rates(r), r, now - i * bandwidth.WINDOW - 1)


def _loop():
    bandwidth.WINDOW, bandwidth.COOLDOWN = 10.0, 0.0
    ctl, opts, r = Control(), options(), random.Random()
    run = None
    _history(r, ctl)
    while True:
        try:
            opts = options()
            if opts["id"] != run:                     # new choices from simulate.py
                run = opts["id"]; r = random.Random(opts["seed"])
                _state["fired"], next_at = 0, time.time() + 2
            _metrics(*ctl.rates(r if opts["seed"] is None else random), r if opts["seed"] is None else random, time.time())
            if random.random() < 0.5: _normal(random)
            done = opts["count"] and _state["fired"] >= opts["count"]
            if not done and time.time() >= next_at:
                sid = r.choice(opts["types"])
                gap = r.uniform(*opts["every"])
                S.SCENARIOS[sid][1](r, ctl)
                _state["fired"] += 1; _state["last"] = sid; next_at = time.time() + gap
                log.info("scenario %s: %s", _state["fired"], sid)
            left = "finished" if opts["count"] and _state["fired"] >= opts["count"] else f"every {opts['every'][0]:g}-{opts['every'][1]:g}s"
            _state["detail"] = f"{_state['fired']} scenarios sent ({left}); types: {', '.join(opts['types'])}"
            registry.health.set(NAME, True, _state["detail"])
        except Exception as e:
            _state["errors"] += 1; next_at = time.time() + 10
            log.exception("simulator"); registry.health.set(NAME, False, f"error: {e}")
        time.sleep(TICK)


def start():
    global _started
    if _started: return
    _started = True
    from collectors import sniffer                    # DNS and scan events are simulated: show them as collected
    sniffer._state.update(mode="capture", iface=["demo0"], detail="simulated")
    threading.Thread(target=_loop, name="simulator", daemon=True).start()


def status():
    return {"ok": _state["errors"] == 0, "detail": _state["detail"], "fired": _state["fired"], "last": _state["last"], "errors": _state["errors"]}
