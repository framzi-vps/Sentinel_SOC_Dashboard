"""Persistence collector (audit A1-21): watches the places malware uses to survive a reboot or log-in.

Runs as the normal user, read-only, no network. Polls every POLL_S seconds with lstat (cheap); hashes a file only when
its stat signature changed. The first scan after start is a silent baseline (stored in kv ns 'persist'), so only
changes made while SENTINEL runs - or while it was stopped, against the saved baseline - produce events.

Watched (category -> MITRE technique used by detectors.rules 'persistence'):
  cron      /etc/crontab, /etc/cron.d, /etc/cron.{hourly,daily,weekly,monthly}, `crontab -l` of this user   T1053.003
  systemd   /etc/systemd/system, ~/.config/systemd/user (units, timers, .wants/ symlinks)                 T1543.002
  autostart /etc/xdg/autostart, ~/.config/autostart (*.desktop)                                            T1547.013
  shell     ~/.bashrc ~/.profile ~/.bash_profile ~/.bash_login ~/.bash_logout ~/.bash_aliases ~/.zshrc
            ~/.zprofile ~/.xprofile ~/.xsessionrc /etc/profile /etc/bash.bashrc /etc/profile.d /etc/environment T1546.004
  ssh_keys  ~/.ssh/authorized_keys, ~/.ssh/authorized_keys2, ~/.ssh/rc                                    T1098.004
  preload   /etc/ld.so.preload, /etc/ld.so.conf.d; LD_PRELOAD / LD_LIBRARY_PATH in this user's processes  T1574.006
Directories we cannot read (e.g. /etc/cron.d is 0700 on this host) are still watched through their own mtime:
any file added/removed inside changes it ("dir_changed", content unknown).

Events (source 'persistence'):
  persist_added | persist_modified | persist_removed   path, data{category, sha256, size, owner, mode, mtime,
        link_target?, snippet (first lines, capped), suspicious[list of reasons], package_update bool, unreadable bool}
  persist_dir_changed   unreadable directory whose mtime changed
  persist_preload_env   process with LD_PRELOAD/LD_LIBRARY_PATH not seen in the baseline: pid, process, data{exe, var, value}
  severity on the event is 0; detectors.rules decides alert severity.
package_update=true when dpkg wrote /var/log/dpkg.log within PKG_WINDOW s and the path is listed in a dpkg *.list file
(an apt upgrade replacing a unit). The event is still stored; the rule lowers it to info. /etc/ld.so.preload is never
treated as a package update.

HTTP (bp "persist" -> /api/persist/...):
  GET /api/persist/status -> {ok, detail, watched, last_scan, baseline_ts, changes}
  GET /api/persist/items  -> {items:[{path, category, sha256, size, owner, mtime, unreadable, link_target}]}
"""
import glob, hashlib, logging, os, stat, subprocess, threading, time
try: import pwd
except ImportError: pwd = None                 # Windows: this collector stays off
from flask import Blueprint, jsonify
from core import db, registry

log = logging.getLogger("persistence")
NAME = "collectors.persistence"
POLL_S = 30.0
MAX_FILES = 5000
MAX_READ = 256 * 1024
SNIPPET_LINES, SNIPPET_CHARS = 12, 1500
PKG_WINDOW = 15 * 60
HOME = os.path.expanduser("~")

DIRS = [  # (category, directory, recursive)
    ("cron", "/etc/cron.d", False), ("cron", "/etc/cron.hourly", False), ("cron", "/etc/cron.daily", False),
    ("cron", "/etc/cron.weekly", False), ("cron", "/etc/cron.monthly", False),
    ("systemd", "/etc/systemd/system", True), ("systemd", os.path.join(HOME, ".config/systemd/user"), True),
    ("autostart", "/etc/xdg/autostart", False), ("autostart", os.path.join(HOME, ".config/autostart"), False),
    ("shell", "/etc/profile.d", False), ("preload", "/etc/ld.so.conf.d", False),
]
FILES = [("cron", "/etc/crontab"), ("preload", "/etc/ld.so.preload"),
         ("shell", "/etc/profile"), ("shell", "/etc/bash.bashrc"), ("shell", "/etc/environment")] + \
        [("shell", os.path.join(HOME, f)) for f in (".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout",
                                                     ".bash_aliases", ".zshrc", ".zprofile", ".xprofile", ".xsessionrc")] + \
        [("ssh_keys", os.path.join(HOME, ".ssh", f)) for f in ("authorized_keys", "authorized_keys2", "rc")]
SUSPICIOUS_TOKENS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/", "curl ", "wget ", "| sh", "|sh", "| bash", "|bash",
                     "base64 -d", "base64 --decode", "nc ", "ncat ", "socat ", "/dev/tcp/", "python -c", "python3 -c",
                     "LD_PRELOAD", "chmod +x", "mkfifo")

_lock = threading.Lock()
_items = {}            # path -> record
_env_seen = set()      # (exe, var, value)
_state = {"last_scan": 0, "baseline_ts": None, "changes": 0, "ok": True, "detail": "starting", "watched": 0}
_started = False


def _owner(uid):
    try: return pwd.getpwuid(uid).pw_name
    except Exception: return str(uid)


def _sig(st):
    return [st.st_mtime_ns, st.st_size, st.st_ino, st.st_mode, st.st_uid]


def _suspicious(text):
    t = text or ""
    return sorted({tok.strip() for tok in SUSPICIOUS_TOKENS if tok in t})


def _read(path):
    """-> (sha256, snippet, suspicious) or (None, None, []) if unreadable. Never follows into non-regular files."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None, None, []
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode): return None, None, []
        raw = os.read(fd, MAX_READ)
    except OSError:
        return None, None, []
    finally:
        os.close(fd)
    text = raw.decode("utf-8", "replace")
    lines = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    return hashlib.sha256(raw).hexdigest(), "\n".join(lines[:SNIPPET_LINES])[:SNIPPET_CHARS], _suspicious(text)


def _record(cat, path, st, unreadable_dir=False):
    r = {"path": path, "category": cat, "sig": _sig(st), "size": st.st_size, "owner": _owner(st.st_uid),
         "mode": oct(st.st_mode & 0o7777), "mtime": st.st_mtime, "unreadable": unreadable_dir}
    if stat.S_ISLNK(st.st_mode):
        try: r["link_target"] = os.readlink(path)
        except OSError: r["link_target"] = None
        r["sha256"] = hashlib.sha256(str(r["link_target"]).encode()).hexdigest()
        r["suspicious"] = _suspicious(r["link_target"] or "")
    elif unreadable_dir:
        r["sha256"] = None
    return r


def _scan():
    """-> {path: (category, lstat)} of everything watched right now (plus unreadable dirs as their own entry)."""
    found = {}
    for cat, p in FILES:
        try: found[p] = (cat, os.lstat(p), False)
        except OSError: pass
    for cat, d, rec in DIRS:
        try: dst = os.lstat(d)
        except OSError: continue
        if not stat.S_ISDIR(dst.st_mode): continue
        if not os.access(d, os.R_OK | os.X_OK):
            found[d + "/"] = (cat, dst, True); continue
        pattern = os.path.join(glob.escape(d), "**", "*") if rec else os.path.join(glob.escape(d), "*")
        try: paths = glob.glob(pattern, recursive=rec, include_hidden=True)
        except TypeError: paths = glob.glob(pattern, recursive=rec)
        for p in paths:
            if len(found) >= MAX_FILES: break
            try: st = os.lstat(p)
            except OSError: continue
            if stat.S_ISDIR(st.st_mode): continue
            found[p] = (cat, st, False)
    return found


def _crontab():
    """This user's crontab via `crontab -l` (spool dir is not readable). -> text or '' ; None on error."""
    try:
        r = subprocess.run(["/usr/bin/crontab", "-l"], capture_output=True, timeout=10, text=True, shell=False,
                           env={"PATH": "/usr/bin:/bin", "LANG": "C"})
    except Exception:
        return None
    if r.returncode == 0: return r.stdout[:MAX_READ]
    return "" if "no crontab" in (r.stderr or "") else None


def _dpkg_recent():
    try: return time.time() - os.stat("/var/log/dpkg.log").st_mtime < PKG_WINDOW
    except OSError: return False


def _dpkg_owned(path):
    """True if a dpkg *.list file names this exact path (an anchored whole-line match, not a substring)."""
    target = (path.rstrip("/") + "\n").encode()
    for lf in glob.glob("/var/lib/dpkg/info/*.list"):
        try:
            with open(lf, "rb") as f:
                for line in f:
                    if line == target: return True
        except OSError: continue
    return False


def _env_scan():
    """LD_PRELOAD / LD_LIBRARY_PATH in processes we can read (this user's). -> {(exe,var,value): (pid, name)}"""
    out = {}
    for pdir in glob.glob("/proc/[0-9]*"):
        try:
            with open(pdir + "/environ", "rb") as f: env = f.read(64 * 1024)
        except OSError: continue
        if b"LD_" not in env: continue
        for kv in env.split(b"\0"):
            for var in (b"LD_PRELOAD=", b"LD_LIBRARY_PATH="):
                if kv.startswith(var):
                    try: exe = os.readlink(pdir + "/exe")
                    except OSError: exe = "?"
                    try:
                        with open(pdir + "/comm") as f: name = f.read().strip()
                    except OSError: name = "?"
                    val = kv[len(var):].decode("utf-8", "replace")[:500]
                    out[(exe, var[:-1].decode(), val)] = (int(pdir.rsplit("/", 1)[1]), name)
    if len(out) > MAX_FILES: out = dict(list(out.items())[:MAX_FILES])
    return out


def _emit(kind, rec, summary, **extra):
    data = {k: rec.get(k) for k in ("category", "sha256", "size", "owner", "mode", "mtime", "link_target", "snippet",
                                    "unreadable") if rec.get(k) is not None}
    data["suspicious"] = rec.get("suspicious") or []
    data.update(extra)
    _state["changes"] += 1
    return db.insert_event("persistence", kind, severity=0, user=rec.get("owner"), summary=summary,
                           domain=None, data={**data, "path": rec["path"]}, process=None)


def _check_once(baseline):
    found = _scan()
    ct = _crontab()
    now = time.time()
    with _lock:
        cur_paths = set(found)
        ckey = "crontab:" + pwd.getpwuid(os.getuid()).pw_name
        if ct is not None or ckey in _items: cur_paths.add(ckey)      # `crontab -l` failing is not a removal
        pkg = None
        for path, (cat, st, unreadable) in found.items():
            old = _items.get(path)
            if old and old["sig"] == _sig(st): continue
            rec = _record(cat, path, st, unreadable)
            if not unreadable and "sha256" not in rec:
                rec["sha256"], rec["snippet"], rec["suspicious"] = _read(path)
            if old and old.get("sha256") == rec.get("sha256") and rec.get("sha256") is not None:
                _items[path] = rec; continue            # touched (mtime) but same content
            _items[path] = rec
            if baseline: continue
            if pkg is None: pkg = _dpkg_recent()
            pkg_upd = bool(pkg and path != "/etc/ld.so.preload" and _dpkg_owned(path))
            if unreadable:
                _emit("persist_dir_changed", rec, f"{cat}: contents of unreadable {path} changed", package_update=pkg_upd)
            elif old:
                _emit("persist_modified", rec, f"{cat}: {path} modified", package_update=pkg_upd)
            else:
                _emit("persist_added", rec, f"{cat}: {path} added", package_update=pkg_upd)
        if ct is not None:
            key = "crontab:" + pwd.getpwuid(os.getuid()).pw_name
            h = hashlib.sha256(ct.encode()).hexdigest()
            old = _items.get(key)
            if not old or old.get("sha256") != h:
                lines = [l for l in ct.splitlines() if l.strip() and not l.lstrip().startswith("#")]
                rec = {"path": key, "category": "cron", "sig": None, "sha256": h, "size": len(ct),
                       "owner": key.split(":", 1)[1], "mtime": now, "unreadable": False,
                       "snippet": "\n".join(lines[:SNIPPET_LINES])[:SNIPPET_CHARS], "suspicious": _suspicious(ct)}
                existed = bool(old and old.get("size"))
                _items[key] = rec
                if not baseline and (lines or existed):
                    _emit("persist_modified" if existed else "persist_added", rec,
                          f"cron: crontab of {rec['owner']} {'changed' if existed else 'created'}")
        for path in [p for p in _items if p not in cur_paths]:
            rec = _items.pop(path)
            if not baseline: _emit("persist_removed", rec, f"{rec['category']}: {path} removed")
        envs = _env_scan()
        for key, (pid, name) in envs.items():
            if key in _env_seen: continue
            _env_seen.add(key)
            if baseline: continue
            exe, var, val = key
            _state["changes"] += 1
            db.insert_event("persistence", "persist_preload_env", severity=0, pid=pid, process=name,
                            summary=f"{name} (pid {pid}) runs with {var}={val[:120]}",
                            data={"category": "preload", "exe": exe, "var": var, "value": val,
                                  "suspicious": _suspicious(val)})
        if len(_env_seen) > MAX_FILES: _env_seen.clear(); _env_seen.update(envs)
        _state["watched"] = len(_items)
        _state["last_scan"] = now


def _save():
    with _lock:
        snap = {p: {k: v for k, v in r.items()} for p, r in _items.items()}
        envs = [list(k) for k in _env_seen]
    db.kv_set("persist", "baseline", {"items": snap, "env": envs, "ts": _state["baseline_ts"]})


def _load():
    try: b = db.kv_get("persist", "baseline")
    except Exception: b = None
    if not isinstance(b, dict) or not isinstance(b.get("items"), dict): return False
    with _lock:
        _items.update(b["items"])
        _env_seen.update(tuple(x) for x in b.get("env") or [] if isinstance(x, list) and len(x) == 3)
    _state["baseline_ts"] = b.get("ts")
    return True


def _loop():
    have = False
    try: have = _load()
    except Exception: log.exception("load baseline")
    first = True
    while True:
        t0 = time.time()
        try:
            baseline = first and not have
            _check_once(baseline)
            if baseline: _state["baseline_ts"] = time.time()
            _save()
            first = False
            _state["ok"], _state["detail"] = True, f"watching {_state['watched']} items, {_state['changes']} changes"
            registry.health.set(NAME, True, _state["detail"])
        except Exception as e:
            log.exception("persistence scan")
            _state["ok"], _state["detail"] = False, f"scan failed: {e}"
            registry.health.set(NAME, False, _state["detail"])
        time.sleep(max(POLL_S - (time.time() - t0), 2.0))


def start():
    global _started
    if _started: return
    _started = True
    if pwd is None:
        _state["ok"], _state["detail"] = False, "persistence monitoring is not available on Windows"
        registry.health.set(NAME, False, _state["detail"]); return
    threading.Thread(target=_loop, name="persistence", daemon=True).start()


def status():
    return {"ok": _state["ok"], "detail": _state["detail"]}


bp = Blueprint("persist", __name__)


@bp.get("/status")
def api_status():
    return jsonify(ok=_state["ok"], detail=_state["detail"], watched=_state["watched"], last_scan=_state["last_scan"],
                   baseline_ts=_state["baseline_ts"], changes=_state["changes"])


@bp.get("/items")
def api_items():
    with _lock:
        items = [{k: r.get(k) for k in ("path", "category", "sha256", "size", "owner", "mtime", "unreadable",
                                        "link_target")} for r in _items.values()]
    return jsonify(items=sorted(items, key=lambda x: (x["category"], x["path"])))
