"""Thunderbird local mailbox scanner (read-only).  Blueprint name "mailbox" -> /api/mailbox/...

Finds Thunderbird profiles (config "thunderbird_profile", ~/.thunderbird/*/, ~/snap/thunderbird/common/.thunderbird/*/,
~/.var/app/org.mozilla.Thunderbird/.thunderbird/*/, ~/thunderbird[/*]) and their mail stores (Mail/, ImapMail/ and any
custom mail.server.*.directory from prefs.js). Only INBOX-like folders + Junk/Spam are scanned by default
(override with config "mailbox_folders": ["Inbox", "Junk", ...] or ["*"] for every folder). Both mbox files and
maildir folders are supported. Files are opened read-only ('rb') and never modified or locked; .msf indexes are skipped;
messages Thunderbird flagged as deleted (X-Mozilla-Status 0x0008) are skipped.
For each folder the newest 300 messages are analysed with phishing.analyzer.analyze_eml (offline); results are kept in
db.kv (ns "mailbox_msg", key = message hash) so messages are never rescanned, and unchanged folders (same size+mtime) are
skipped entirely. Suspicious/malicious messages also become `phish_scan` events (source "mailbox", data.subject/from/
folder/message_id/msg_hash); malicious ones dated within the last 14 days raise an alert (rule "phishing_analysis").
Background scan every 10 minutes (first scan ~30 s after start). Bodies are never returned over the API.

HTTP ENDPOINTS
  GET  /api/mailbox/status
       -> {"ok", "running": bool, "last_scan": epoch|null, "next_scan": epoch|null, "interval": 600,
           "profiles": [{"path","name","has_store"}], "folders": [{"profile","folder","path","type":"mbox"|"maildir","size",
           "last_scanned"}], "counts": {"total","malicious","suspicious","likely_safe","unknown"},
           "last_stats": {...scan stats...}, "last_error": str|null}
  POST /api/mailbox/scan        JSON optional {"force": bool}  (force = ignore unchanged-folder shortcut)
       -> {"started": true} | {"started": false, "running": true}
  GET  /api/mailbox/messages?verdict=malicious|suspicious|likely_safe|flagged&limit=100&q=<subject/from substring>
       -> [{"id","profile","folder","message_id","subject","from","from_addr","display_name","date","ts",
            "verdict","score","brand_match","findings":[top 3],"n_urls","n_attachments","scanned_at"}]
            sorted by message date, newest first ("flagged" = suspicious + malicious)
  GET  /api/mailbox/message/<id>
       -> full analysis (analyzer email shape: headers, auth, received, urls, attachments, findings, iocs) + folder
          info; 404 {"error"} if unknown.
PYTHON API
  find_profiles() -> [path]; find_folders(profile) -> [{...}]; scan(profiles=None, per_folder=300, force=False) -> stats
  list_messages(verdict=None, limit=100, q=None) -> [...]; get_message(id) -> dict|None
"""
import email.utils, glob, hashlib, logging, os, re, threading, time

from core import config, db, registry
from . import analyzer

log = logging.getLogger("phishing.mailbox")
NAME = "phishing.mailbox"
INTERVAL = 600
PER_FOLDER = 300
MAX_MSG = 30 * 1024 * 1024
INDEX_MAX = 5000
ALERT_MAX_AGE = 14 * 86400
DEFAULT_FOLDERS = {"inbox", "junk", "spam", "bulk mail", "junk e-mail", "junk email", "bulk"}
SKIP_EXT = (".msf", ".dat", ".json", ".html", ".sqlite", ".sqlite-wal", ".sqlite-shm", ".mozlz4", ".js", ".txt",
            ".log", ".bak", ".tmp", ".lock")
_lock = threading.Lock()
_state = {"running": False, "last_scan": None, "next_scan": None, "last_stats": None, "last_error": None}
_idx_lock = threading.Lock()
_wake = threading.Event()


# ---------------------------------------------------------------- discovery
def _is_profile(p):
    return os.path.isdir(p) and any(os.path.exists(os.path.join(p, x)) for x in ("prefs.js", "Mail", "ImapMail"))


def find_profiles():
    home = os.path.expanduser("~")
    cands = []
    cfg = (config.get("thunderbird_profile") or "").strip()
    if cfg:
        cands.append(os.path.expanduser(cfg))
    for g in (".thunderbird/*/", "snap/thunderbird/common/.thunderbird/*/",
              ".var/app/org.mozilla.Thunderbird/.thunderbird/*/", "thunderbird", "thunderbird/*/"):
        cands += sorted(glob.glob(os.path.join(home, g)))
    out, seen = [], set()
    for c in cands:
        c = os.path.realpath(c.rstrip("/"))
        if c not in seen and _is_profile(c):
            seen.add(c)
            out.append(c)
    return out


def _store_dirs(profile):
    dirs = [os.path.join(profile, "Mail"), os.path.join(profile, "ImapMail")]
    try:
        with open(os.path.join(profile, "prefs.js"), encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.search(r'user_pref\("mail\.server\.[^"]+\.directory(-rel)?",\s*"([^"]+)"\)', line)
                if m:
                    p = m.group(2)
                    if m.group(1):
                        p = p.replace("[ProfD]", profile.rstrip("/") + "/")
                    dirs.append(p)
    except OSError:
        pass
    out = []
    for d in dirs:
        d = os.path.realpath(d)
        if os.path.isdir(d) and not any(d == o or d.startswith(o + os.sep) for o in out):
            out = [o for o in out if not o.startswith(d + os.sep)] + [d]
    return out


def _wanted(name):
    want = config.get("mailbox_folders") or None
    n = name.lower()
    if want:
        return "*" in want or n in {w.lower() for w in want}
    return n in DEFAULT_FOLDERS


def _pretty(profile, path):
    rel = os.path.relpath(path, profile)
    return rel.replace(".sbd" + os.sep, "/")


def find_folders(profile, all_folders=False):
    res = []
    for root in _store_dirs(profile):
        for dp, dns, fns in os.walk(root):
            if len(res) > 500:
                break
            # maildir folders
            for d in list(dns):
                full = os.path.join(dp, d)
                if os.path.isdir(os.path.join(full, "cur")) and (all_folders or _wanted(d)):
                    res.append({"profile": os.path.basename(profile), "folder": _pretty(profile, full), "path": full,
                                "type": "maildir"})
            for fn in fns:
                if fn.lower().endswith(SKIP_EXT) or fn.startswith("."):
                    continue
                if not (all_folders or _wanted(fn)):
                    continue
                full = os.path.join(dp, fn)
                try:
                    if os.path.getsize(full) == 0:
                        continue
                except OSError:
                    continue
                res.append({"profile": os.path.basename(profile), "folder": _pretty(profile, full), "path": full,
                            "type": "mbox"})
    return res


# ---------------------------------------------------------------- read-only readers
def _mbox_offsets(path):
    """Byte offsets of every 'From ' separator line (read-only chunked scan)."""
    offs = []
    pat = re.compile(rb"\nFrom ")
    with open(path, "rb") as f:
        head = f.read(5)
        if head == b"From ":
            offs.append(0)
        f.seek(0)
        pos, tail = 0, b""
        while True:
            chunk = f.read(4 * 1024 * 1024)
            if not chunk:
                break
            buf = tail + chunk
            base = pos - len(tail)
            for m in pat.finditer(buf):
                o = base + m.start() + 1
                if not offs or offs[-1] != o:
                    offs.append(o)
            tail = buf[-6:]
            pos += len(chunk)
        size = pos
    return offs, size


def _mbox_tail_offsets(path, n, chunk=4 * 1024 * 1024):
    """Offsets of the last n 'From ' separators, reading backwards from EOF (cost ~ size of the newest n messages,
    not of the whole mbox, which can be many GB). -> (ascending offsets, size)."""
    pat = re.compile(rb"\nFrom ")
    size = os.path.getsize(path)
    offs, pos, carry = [], size, b""          # offs collected in descending order
    with open(path, "rb") as f:
        while pos > 0 and len(offs) < n:
            step = min(chunk, pos)
            pos -= step
            f.seek(pos)
            buf = f.read(step) + carry
            for m in reversed(list(pat.finditer(buf))):
                o = pos + m.start() + 1
                if not offs or o < offs[-1]:
                    offs.append(o)
            carry = buf[:6]
        if pos == 0 and len(offs) < n and (not offs or offs[-1] != 0):
            f.seek(0)
            if f.read(5) == b"From ":
                offs.append(0)
    return sorted(offs)[-n:], size


def _iter_mbox_newest(path, n):
    offs, size = _mbox_tail_offsets(path, n)
    bounds = list(zip(offs, offs[1:] + [size]))[-n:]
    with open(path, "rb") as f:
        for start, end in reversed(bounds):
            f.seek(start)
            raw = f.read(min(end - start, MAX_MSG))
            nl = raw.find(b"\n")
            yield raw[nl + 1:] if nl >= 0 else raw


def _iter_maildir_newest(path, n):
    files = []
    for sub in ("cur", "new"):
        d = os.path.join(path, sub)
        try:
            for fn in os.listdir(d):
                fp = os.path.join(d, fn)
                try:
                    files.append((os.path.getmtime(fp), fp))
                except OSError:
                    pass
        except OSError:
            pass
    for _, fp in sorted(files, reverse=True)[:n]:
        try:
            with open(fp, "rb") as f:
                yield f.read(MAX_MSG)
        except OSError:
            continue


def _folder_sig(folder):
    p = folder["path"]
    try:
        if folder["type"] == "maildir":
            st = [os.stat(os.path.join(p, s)) for s in ("cur", "new") if os.path.isdir(os.path.join(p, s))]
            return [sum(s.st_mtime for s in st), sum(s.st_nlink for s in st)]
        st = os.stat(p)
        return [st.st_size, st.st_mtime]
    except OSError:
        return None


def _header_block(raw):
    end = raw.find(b"\n\n")
    if end < 0:
        end = raw.find(b"\r\n\r\n")
    return raw[: end if 0 <= end < 256 * 1024 else 64 * 1024]


def _is_deleted(hb):
    m = re.search(rb"(?im)^X-Mozilla-Status:\s*([0-9a-f]{1,4})", hb)
    try:
        return bool(m and int(m.group(1), 16) & 0x0008)
    except ValueError:
        return False


def _msg_hash(hb, raw):
    m = re.search(rb"(?im)^Message-ID:\s*(<[^>\r\n]+>|\S+)", hb)
    if m:
        mid = m.group(1).strip().decode("utf-8", "replace")
        return hashlib.sha256(mid.encode()).hexdigest()[:20], mid
    return hashlib.sha256(raw[:65536]).hexdigest()[:20], ""


# ---------------------------------------------------------------- index helpers
def _load_index():
    return db.kv_get("mailbox", "index") or []


def _save_index(idx):
    idx.sort(key=lambda x: -(x.get("ts") or 0))
    db.kv_set("mailbox", "index", idx[:INDEX_MAX])


def _parse_date(s):
    try:
        dt = email.utils.parsedate_to_datetime(s)
        return dt.timestamp() if dt else None
    except Exception:
        return None


# ---------------------------------------------------------------- scanning
def scan(profiles=None, per_folder=PER_FOLDER, force=False):
    """Scan profiles (default: auto-detected). Returns stats dict. Thread-safe (one scan at a time)."""
    if not _lock.acquire(blocking=False):
        return {"error": "scan already running"}
    _state["running"] = True
    t0 = time.time()
    st = {"profiles": 0, "folders": 0, "folders_unchanged": 0, "scanned": 0, "already_seen": 0, "deleted_skipped": 0,
          "malicious": 0, "suspicious": 0, "likely_safe": 0, "errors": 0}
    try:
        profiles = profiles if profiles is not None else find_profiles()
        st["profiles"] = len(profiles)
        with _idx_lock:
            idx = _load_index()
        new_entries = []
        folders_state = db.kv_get("mailbox", "folders") or {}
        for prof in profiles:
            for fo in find_folders(prof):
                st["folders"] += 1
                sig = _folder_sig(fo)
                prev = folders_state.get(fo["path"], {})
                if not force and sig and prev.get("sig") == sig:
                    st["folders_unchanged"] += 1
                    continue
                try:
                    it = _iter_maildir_newest(fo["path"], per_folder) if fo["type"] == "maildir" \
                        else _iter_mbox_newest(fo["path"], per_folder)
                    n_here = 0
                    for raw in it:
                        try:
                            hb = _header_block(raw)
                            if _is_deleted(hb):
                                st["deleted_skipped"] += 1
                                continue
                            h, mid = _msg_hash(hb, raw)
                            if db.kv_get("mailbox_msg", h) is not None:
                                st["already_seen"] += 1
                                continue
                            entry = _analyze_store(raw, h, mid, fo)
                            new_entries.append(entry)
                            st["scanned"] += 1
                            n_here += 1
                            st[entry["verdict"]] = st.get(entry["verdict"], 0) + 1
                            time.sleep(0.002)  # keep CPU low
                        except Exception:
                            st["errors"] += 1
                            log.exception("message in %s", fo["folder"])
                    folders_state[fo["path"]] = {"sig": sig, "last_scanned": time.time(), "profile": fo["profile"],
                                                 "folder": fo["folder"], "type": fo["type"],
                                                 "scanned_total": prev.get("scanned_total", 0) + n_here}
                except Exception as e:
                    st["errors"] += 1
                    log.warning("folder %s: %s", fo["path"], e)
        with _idx_lock:
            idx = _load_index()
            known = {e["id"] for e in idx}
            idx += [e for e in new_entries if e["id"] not in known]
            _save_index(idx)
        db.kv_set("mailbox", "folders", folders_state)
        st["duration_s"] = round(time.time() - t0, 2)
        _state.update(last_scan=time.time(), last_stats=st, last_error=None)
        registry.health.set(NAME, True, f"{st['profiles']} profile(s), {st['folders']} folder(s), "
                                        f"{st['scanned']} new msg, {st['malicious']} malicious")
        return st
    except Exception as e:
        log.exception("scan")
        _state["last_error"] = str(e)
        registry.health.set(NAME, False, f"scan failed: {e}")
        st["error"] = str(e)
        return st
    finally:
        _state["running"] = False
        _state["next_scan"] = time.time() + INTERVAL      # any scan (background or manual) resets the schedule
        _lock.release()


def _analyze_store(raw, h, mid, fo):
    res = analyzer.analyze_eml(raw)
    hd = res.get("headers", {})
    ts = _parse_date(hd.get("date", ""))
    top = [f for f in res.get("findings", []) if f["severity"] > 0][:3]
    entry = {"id": h, "profile": fo["profile"], "folder": fo["folder"], "message_id": mid[:300],
             "subject": hd.get("subject", "")[:300], "from": hd.get("from", "")[:300], "from_addr": hd.get("from_addr"),
             "display_name": hd.get("display_name"), "date": hd.get("date"), "ts": ts or time.time(),
             "verdict": res.get("verdict"), "score": res.get("score"), "brand_match": res.get("brand_match"),
             "findings": top, "n_urls": len(res.get("urls", [])), "n_attachments": len(res.get("attachments", [])),
             "scanned_at": time.time()}
    full = dict(res)
    full.update(id=h, profile=fo["profile"], folder=fo["folder"], message_id=mid[:300], scanned_at=entry["scanned_at"])
    db.kv_set("mailbox_msg", h, full)
    if res.get("verdict") in ("malicious", "suspicious"):
        recent = ts is None or time.time() - ts < ALERT_MAX_AGE
        try:
            analyzer.record(res, source="mailbox", alert=recent,
                            extra={"folder": fo["folder"], "profile": fo["profile"], "message_id": mid[:300],
                                   "msg_hash": h, "date": hd.get("date")})
        except Exception:
            log.exception("record")
    return entry


# ---------------------------------------------------------------- queries
def list_messages(verdict=None, limit=100, q=None):
    with _idx_lock:
        idx = _load_index()
    if verdict == "flagged":
        idx = [e for e in idx if e.get("verdict") in ("malicious", "suspicious")]
    elif verdict:
        idx = [e for e in idx if e.get("verdict") == verdict]
    if q:
        ql = q.lower()
        idx = [e for e in idx if ql in (e.get("subject") or "").lower() or ql in (e.get("from") or "").lower()]
    return idx[: max(1, min(int(limit), INDEX_MAX))]


def get_message(h):
    if not re.fullmatch(r"[0-9a-f]{8,64}", h or ""):
        return None
    return db.kv_get("mailbox_msg", h)


def _counts():
    c = {"total": 0, "malicious": 0, "suspicious": 0, "likely_safe": 0, "unknown": 0}
    for e in _load_index():
        c["total"] += 1
        v = e.get("verdict") or "unknown"
        c[v] = c.get(v, 0) + 1
    return c


# ---------------------------------------------------------------- module protocol
def _loop():
    while True:
        try:
            wait = (_state["next_scan"] or 0) - time.time()
            if wait > 0:
                _wake.wait(min(wait, 60))
                _wake.clear()
                continue
            if not _state["running"]:
                scan()
            else:
                _state["next_scan"] = time.time() + INTERVAL
        except Exception as e:
            log.exception("mailbox loop")
            registry.health.set(NAME, False, f"loop error: {e}")
            _state["next_scan"] = time.time() + INTERVAL
            time.sleep(5)


_started = False


def start():
    global _started
    if _started:
        return
    _started = True
    _state["next_scan"] = time.time() + 30
    threading.Thread(target=_loop, name="mailbox-scan", daemon=True).start()


def status():
    try:
        profs = find_profiles()
        folders = sum(len(find_folders(p)) for p in profs)
    except Exception as e:
        return {"ok": False, "detail": f"discovery error: {e}"}
    if _state["last_error"]:
        return {"ok": False, "detail": f"last scan failed: {_state['last_error']}"}
    if not profs:
        return {"ok": True, "detail": "no Thunderbird profile found (set thunderbird_profile in settings)"}
    if not folders:
        empty = [os.path.basename(p) for p in profs if not _store_dirs(p)]
        return {"ok": True, "detail": f"{len(profs)} profile(s), 0 folders"
                + (f" - {', '.join(empty)} has no Mail/ or ImapMail/ store yet (no mail account configured or "
                   f"messages not downloaded for offline use)" if empty else
                   " - no Inbox/Junk/Spam folders (set mailbox_folders to [\"*\"] to scan all)")}
    ls = _state["last_stats"] or {}
    return {"ok": True, "detail": f"{len(profs)} profile(s), {folders} folder(s); "
                                  + (f"last scan {int(time.time() - _state['last_scan'])}s ago, {ls.get('scanned', 0)} new"
                                     if _state["last_scan"] else "not scanned yet")}


try:
    from flask import Blueprint, jsonify, request
    bp = Blueprint("mailbox", __name__)

    @bp.get("/status")
    def _api_status():
        try:
            profs = find_profiles()
            fstate = db.kv_get("mailbox", "folders") or {}
            folders = []
            for p in profs:
                for fo in find_folders(p):
                    s = fstate.get(fo["path"], {})
                    try:
                        size = os.path.getsize(fo["path"]) if fo["type"] == "mbox" else None
                    except OSError:
                        size = None
                    folders.append({**fo, "size": size, "last_scanned": s.get("last_scanned"),
                                    "scanned_total": s.get("scanned_total", 0)})
            return jsonify({"ok": not _state["last_error"], "running": _state["running"], "last_scan": _state["last_scan"],
                            "next_scan": _state["next_scan"], "interval": INTERVAL,
                            "profiles": [{"path": p, "name": os.path.basename(p), "has_store": bool(_store_dirs(p))}
                                         for p in profs], "folders": folders,
                            "counts": _counts(), "last_stats": _state["last_stats"], "last_error": _state["last_error"]})
        except Exception as e:
            log.exception("status")
            return jsonify(error=str(e)), 500

    @bp.post("/scan")
    def _api_scan():
        if _state["running"]:
            return jsonify(started=False, running=True)
        j = request.get_json(silent=True) or {}
        force = bool(j.get("force"))
        threading.Thread(target=lambda: scan(force=force), name="mailbox-scan-now", daemon=True).start()
        return jsonify(started=True)

    @bp.get("/messages")
    def _api_messages():
        a = request.args
        return jsonify(list_messages(verdict=a.get("verdict") or None, limit=a.get("limit", 100, type=int) or 100,
                                     q=a.get("q") or None))

    @bp.get("/message/<h>")
    def _api_message(h):
        m = get_message(h)
        if not m:
            return jsonify(error="not found"), 404
        return jsonify(m)
except ImportError:
    pass
