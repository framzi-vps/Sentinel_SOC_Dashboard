#!/usr/bin/env python3
"""SENTINEL local SOC dashboard. Run: .venv/bin/python app.py  (or the `soc` alias)."""
import hmac, logging, logging.handlers, os, secrets as pysecrets, sys, threading, time
from flask import Flask, jsonify, redirect, request, send_from_directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from core import config, db, registry

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s",
                    handlers=[logging.handlers.TimedRotatingFileHandler(os.path.join(config.DATA, "soc.log"), when="midnight",
                                                                     backupCount=int(config.get("retention_days", 7))),
                              logging.StreamHandler()])
logging.getLogger("werkzeug").setLevel(logging.WARNING)   # no per-request access log (keeps investigated IOCs out of logs)
app = Flask(__name__, static_folder="static", static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 26 * 1024 * 1024

# ---- Local-only hardening: DNS-rebinding, CSRF, clickjacking, XSS defence-in-depth ----
SESSION_TOKEN = pysecrets.token_urlsafe(32)          # CSRF token (per launch), echoed by JS as X-SOC-Token
SESSIONS = set()                                     # valid session ids (HttpOnly cookie); in memory, die with the process
LOGIN_FILE = os.path.join(config.DATA, ".login_token")   # one-time login secret written by `soc` (0600), max 120 s old
LOGIN_MAX_AGE = 120
LOCKED_PAGE = ("<!DOCTYPE html><meta charset=utf-8><title>SENTINEL locked</title><body style='background:#0a0e14;color:#d5dde8;"
               "font:16px system-ui;padding:40px'><h1>SENTINEL is locked</h1><p>Open it from a terminal with <code>soc</code> "
               "(or <code>soc open</code> if it is already running). Each launch creates a one-time login link.</p>")

def _authed():
    sid = request.cookies.get("soc_session", "")
    return bool(sid) and any(hmac.compare_digest(sid, s) for s in SESSIONS)

def _take_login_token(t):
    """One-time token: must match data/.login_token, be fresh, and is deleted on first use (success or not)."""
    try:
        st = os.stat(LOGIN_FILE)
        with open(LOGIN_FILE) as f: want = f.read().strip()
        os.remove(LOGIN_FILE)
    except OSError: return False
    return bool(t) and bool(want) and time.time() - st.st_mtime <= LOGIN_MAX_AGE and hmac.compare_digest(t, want)
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
       "connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'")

def _allowed_hosts():
    p = config.get("port"); return {f"127.0.0.1:{p}", f"localhost:{p}"}

@app.before_request
def guard():
    # 1) DNS rebinding: a hostile domain re-pointed at 127.0.0.1 arrives with its own Host header -> refuse.
    if request.host not in _allowed_hosts():
        return jsonify(error="forbidden host"), 403
    # 2) CSRF: any non-GET must come from our own page (same Origin) AND carry the per-launch token.
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("Origin")
        if origin and origin.replace("http://", "", 1) not in _allowed_hosts():
            return jsonify(error="forbidden origin"), 403
        if not hmac.compare_digest(request.headers.get("X-SOC-Token", ""), SESSION_TOKEN):
            return jsonify(error="missing or bad session token"), 403
    elif request.method == "OPTIONS":
        return ("", 403)                                 # no CORS, ever
    if config.DEMO and request.path.startswith("/api/mailbox/scan"):
        return jsonify(error="mailbox scanning is off in demo mode"), 403
    # 3) Authentication: everything except the login endpoint and static assets needs the session cookie,
    #    so other local accounts / sandboxed apps on this machine cannot read SOC data or obtain the CSRF token.
    if request.path == "/login" or request.path.startswith("/static/"): return None
    if not _authed():
        if request.path.startswith("/api/"): return jsonify(error="not logged in - open SENTINEL with `soc`"), 401
        return LOCKED_PAGE, 401, {"Content-Type": "text/html; charset=utf-8"}

@app.teardown_request
def _close_db(exc=None):
    db.close_thread()                 # werkzeug serves each request on a new thread: don't leak its SQLite connection

@app.after_request
def headers(resp):
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), clipboard-read=()"
    if request.path.startswith("/api/"): resp.headers["Cache-Control"] = "no-store"
    return resp

from werkzeug.serving import WSGIRequestHandler
class QuietHandler(WSGIRequestHandler):
    server_version = "SENTINEL"; sys_version = ""      # no 'Werkzeug/x Python/y' banner

def fnum(v, default=None):
    """Parse a time param: epoch seconds, or values < 1e9 meaning 'seconds ago'."""
    try: f = float(v)
    except (TypeError, ValueError): return default
    return time.time() - f if 0 < f < 1e9 else f

@app.get("/login")
def login():
    if not _take_login_token(request.args.get("t", "")):
        return LOCKED_PAGE, 401, {"Content-Type": "text/html; charset=utf-8"}
    sid = pysecrets.token_urlsafe(32); SESSIONS.add(sid)
    r = redirect("/", code=303)
    r.set_cookie("soc_session", sid, samesite="Strict", httponly=True, path="/")
    return r

DEMO_BANNER = ("<style>#ov-cov,#ov-covwarn{display:none}</style>"      # coverage hints are about real monitoring
               "<div style='background:#78350f;color:#fde68a;padding:6px 14px;font-size:13px'>DEMO MODE: every alert and event "
               "here is simulated. Nothing on this computer is being monitored.</div>")
@app.get("/")
def index():
    if config.DEMO:
        with open(os.path.join(app.static_folder, "index.html"), encoding="utf-8") as f: page = f.read()
        r = app.make_response(page.replace("<small>local SOC</small>", "<small>DEMO DATA</small>").replace('<main>', "<main>" + DEMO_BANNER))
    else: r = send_from_directory("static", "index.html")
    r.headers["Cache-Control"] = "no-store"
    r.set_cookie("soc_token", SESSION_TOKEN, samesite="Strict", httponly=False, path="/")  # JS echoes it as X-SOC-Token
    return r

@app.get("/api/events")
def events():
    a = request.args
    return jsonify(db.query_events(source=a.get("source"), kind=a.get("kind"), since=fnum(a.get("since")),
        until=fnum(a.get("until")), limit=max(1, min(a.get("limit", 200, type=int) or 200, 5000)), include_noise=a.get("noise") == "1",
        min_severity=a.get("min_severity", type=int), search=a.get("q"), ip=a.get("ip"), domain=a.get("domain")))

@app.get("/api/alerts")
def alerts():
    a = request.args
    return jsonify(db.query_alerts(status=a.get("status"), since=fnum(a.get("since")),
        limit=max(1, min(a.get("limit", 200, type=int) or 200, 2000)), min_severity=a.get("min_severity", type=int)))

@app.get("/api/alerts/<int:aid>")
def alert(aid):
    al = db.get_alert(aid)
    if not al: return jsonify(error="not found"), 404
    al["events"] = db.get_events_by_ids(al.get("event_ids") or [])
    al["history"] = db.alert_history(aid)      # A3-14: append-only status/notes history
    return jsonify(al)

@app.patch("/api/alerts/<int:aid>")
def alert_update(aid):
    j = request.get_json(force=True) or {}
    if j.get("status") and j["status"] not in ("open", "investigating", "resolved", "closed", "false_positive"):
        return jsonify(error="bad status"), 400
    if j.get("notes") is not None and (not isinstance(j["notes"], str) or len(j["notes"]) > 20000):
        return jsonify(error="notes must be text, at most 20000 characters"), 400
    if not db.get_alert(aid): return jsonify(error="not found"), 404
    db.update_alert(aid, status=j.get("status"), notes=j.get("notes"))
    al = db.get_alert(aid); al["history"] = db.alert_history(aid); return jsonify(al)

@app.get("/api/metrics/<name>")
def metrics(name): return jsonify(db.query_metrics(name, since=fnum(request.args.get("since"))))

@app.get("/api/health")
def health(): return jsonify(registry.statuses())

def _dns_queries(since):
    try:
        from collectors.sniffer import dns_query_stats
        return dns_query_stats(since)["queries"]
    except Exception:
        logging.getLogger("sentinel").exception("dns_query_stats failed")
        return 0

_summary_cache = {"t": 0, "v": None}
@app.get("/api/summary")
def summary():
    if time.time() - _summary_cache["t"] < 5 and _summary_cache["v"] is not None: return jsonify(_summary_cache["v"])
    since = time.time() - 86400; c = db.conn()
    sev = {r[0]: r[1] for r in c.execute("SELECT severity,COUNT(*) FROM alerts WHERE status IN('open','investigating') GROUP BY severity")}
    out = jsonify(
        open_alerts=sum(sev.values()), alerts_by_severity=sev,
        events_24h=c.execute("SELECT COUNT(*) FROM events WHERE ts>=?", (since,)).fetchone()[0],
        noise_24h=c.execute("SELECT COUNT(*) FROM events WHERE ts>=? AND is_noise=1", (since,)).fetchone()[0],
        failed_logins_24h=c.execute("SELECT COUNT(*) FROM events WHERE ts>=? AND kind IN('login_failed','ssh_failed','sudo_failed') "
            "AND is_noise=0 AND COALESCE(json_extract(data,'$.dup'),0)=0", (since,)).fetchone()[0],
        dns_24h=_dns_queries(since))  # A2-04: same definition as the DNS tab (/api/dns/stats)
    _summary_cache.update(t=time.time(), v=out.get_json()); return out

@app.get("/api/settings")
def settings_get():
    c = config.all(); c["api_keys"] = {k: bool(v) for k, v in c.get("api_keys", {}).items()}  # never echo keys
    from core import secrets; c["key_store"] = secrets.store()
    return jsonify(c)

@app.post("/api/settings")
def settings_set():
    j = request.get_json(force=True) or {}
    if "online_lookups" in j: config.set("online_lookups", bool(j["online_lookups"]))
    if "api_keys" in j:
        keys = config.get("api_keys", {}); keys.update({k: v for k, v in j["api_keys"].items() if k in keys and isinstance(v, str)})
        config.set("api_keys", keys)
    return settings_get()

def pruner():
    while True:
        try: db.prune(config.get("retention_days", 7))
        except Exception: logging.exception("prune")
        time.sleep(3600)

PIDFILE = os.path.join(config.DATA, "soc.pid")

def _lock_file(f):
    """Exclusive, non-blocking lock held for the life of the process. Raises OSError if another instance has it."""
    if os.name == "nt":
        import msvcrt
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)

def _pidfile():
    import atexit, signal
    with open(PIDFILE, "w") as f: f.write(str(os.getpid()))       # the real server pid (launcher reads this)
    def _rm(*_):
        try:
            if open(PIDFILE).read().strip() == str(os.getpid()): os.remove(PIDFILE)
        except OSError: pass
    atexit.register(_rm)
    signal.signal(signal.SIGTERM, lambda *a: (_rm(), os._exit(0)))

_LOCK = None
def main():
    global _LOCK
    import socket
    os.umask(0o077); os.chmod(config.DATA, 0o700)
    _LOCK = open(os.path.join(config.DATA, "soc.lock"), "w")
    try: _lock_file(_LOCK)           # one instance only; never touch the other's pid file
    except OSError: print("SENTINEL is already running (soc.lock held)"); sys.exit(1)
    host, port = config.get("host"), int(config.get("port"))
    if host not in ("127.0.0.1", "localhost", "::1"):
        logging.warning("refusing non-loopback bind %r; using 127.0.0.1", host); host = "127.0.0.1"
    probe = socket.socket()
    if os.name != "nt": probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)   # on Windows this would allow a double bind
    try: probe.bind((host, port))                                       # fail fast BEFORE starting collectors
    except OSError as e: print(f"port {port} unavailable: {e}"); sys.exit(1)
    finally: probe.close()
    config.migrate(); _pidfile()
    db.init(); registry.load(app); registry.start_all()
    threading.Thread(target=pruner, daemon=True).start()
    logging.info("SENTINEL on http://%s:%s", host, port)
    app.run(host=host, port=port, threaded=True, use_reloader=False, request_handler=QuietHandler)

if __name__ == "__main__": main()
