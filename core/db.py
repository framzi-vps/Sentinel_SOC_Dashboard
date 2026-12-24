"""SQLite store (data/soc.db, WAL). Thread-safe: one connection per thread.

EVENT fields (all optional except source, kind):
  ts float epoch, source str (e.g. 'connections','dns','auth','detector','phish'),
  kind str (e.g. 'conn_new','dns_query','login_success','login_failed','sudo','ssh_failed'),
  severity int 0-4 (0 info,1 low,2 medium,3 high,4 critical), direction 'in'|'out'|'local'|None,
  src_ip, src_port, dst_ip, dst_port, proto, process, pid, user, domain, summary str,
  data dict (free-form JSON), is_noise 0/1 (bot/background noise; hidden by default in UI)
ALERT fields: rule, severity, title, description, entity (ip/domain/user the alert is about),
  status 'open'|'investigating'|'closed'|'false_positive', event_ids list, data dict, notes str
"""
import json, os, sqlite3, threading, time
from . import bus, config
DB_PATH = os.path.join(config.DATA, "soc.db")
_local = threading.local()
EVENT_COLS = ["ts","source","kind","severity","direction","src_ip","src_port","dst_ip","dst_port",
              "proto","process","pid","user","domain","summary","data","is_noise"]
SCHEMA = """
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts REAL, source TEXT, kind TEXT, severity INTEGER DEFAULT 0,
  direction TEXT, src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, proto TEXT, process TEXT, pid INTEGER,
  user TEXT, domain TEXT, summary TEXT, data TEXT, is_noise INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts); CREATE INDEX IF NOT EXISTS ev_src ON events(source,kind,ts);
CREATE INDEX IF NOT EXISTS ev_dst ON events(dst_ip); CREATE INDEX IF NOT EXISTS ev_sev ON events(severity,ts); CREATE INDEX IF NOT EXISTS ev_dom ON events(domain);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, ts REAL, updated REAL, rule TEXT, severity INTEGER, title TEXT,
  description TEXT, entity TEXT, status TEXT DEFAULT 'open', event_ids TEXT, data TEXT, notes TEXT DEFAULT '', count INTEGER DEFAULT 1);
CREATE INDEX IF NOT EXISTS al_ts ON alerts(ts); CREATE INDEX IF NOT EXISTS al_rule ON alerts(rule,entity,status);
CREATE TABLE IF NOT EXISTS metrics(ts REAL, name TEXT, value REAL, labels TEXT);
CREATE INDEX IF NOT EXISTS m_name ON metrics(name,ts);
CREATE TABLE IF NOT EXISTS kv(ns TEXT, key TEXT, value TEXT, ts REAL, PRIMARY KEY(ns,key));
CREATE TABLE IF NOT EXISTS alert_history(id INTEGER PRIMARY KEY, alert_id INTEGER, ts REAL, field TEXT, old TEXT, new TEXT);
CREATE INDEX IF NOT EXISTS ah_alert ON alert_history(alert_id,ts);
CREATE TRIGGER IF NOT EXISTS ah_no_update BEFORE UPDATE ON alert_history BEGIN SELECT RAISE(ABORT,'alert_history is append-only'); END;
"""
LIVE_DB = os.path.realpath(os.path.join(config.DATA, "soc.db"))
def _under_test():
    import sys
    main = os.path.basename(sys.argv[0] or "") if sys.argv else ""
    return os.environ.get("SENTINEL_TEST") == "1" or ("unittest" in sys.modules and main != "app.py") \
        or os.sep + "tests" + os.sep in os.path.abspath(sys.argv[0] if sys.argv and sys.argv[0] else "")
def conn():
    c = getattr(_local, "c", None)
    if c is None:
        # Hard guard (2026-12-21 incident: detector test fixtures landed in the live DB as 27 fake alerts).
        if _under_test() and os.path.realpath(DB_PATH) == LIVE_DB:
            raise RuntimeError(f"refusing to open the live database {LIVE_DB} from test code; set core.db.DB_PATH first")
        os.makedirs(config.DATA, exist_ok=True)
        c = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA synchronous=NORMAL")
        _local.c = c
    return c
def close_thread():
    """Close this thread's connection (used after each HTTP request)."""
    c = getattr(_local, "c", None)
    if c is not None:
        try: c.close()
        except Exception: pass
        _local.c = None

def reset(path=None):
    """Tests: point at another DB file and drop this thread's cached connection."""
    global DB_PATH
    close_thread()
    if path: DB_PATH = path

def init():
    conn().executescript(SCHEMA); conn().commit()
def _row(r):
    d = dict(r)
    for k in ("data", "event_ids"):
        if k in d and d[k]:
            try: d[k] = json.loads(d[k])
            except Exception: pass
    return d

def insert_event(source, kind, publish=True, **f):
    """Store an event and publish it on the bus. Returns the event dict (with id)."""
    f.setdefault("ts", time.time()); f["source"] = source; f["kind"] = kind
    ev = {k: f.get(k) for k in EVENT_COLS}
    ev["severity"] = ev["severity"] or 0; ev["is_noise"] = 1 if ev["is_noise"] else 0
    row = dict(ev); row["data"] = json.dumps(ev["data"] or {})
    c = conn(); cur = c.execute(f"INSERT INTO events({','.join(EVENT_COLS)}) VALUES({','.join('?'*len(EVENT_COLS))})",
                                [row[k] for k in EVENT_COLS]); c.commit()
    ev["id"] = cur.lastrowid
    if publish: bus.publish(ev)
    return ev

def query_events(source=None, kind=None, since=None, until=None, limit=200, include_noise=False,
                 min_severity=None, search=None, ip=None, domain=None):
    q, a = "SELECT * FROM events WHERE 1=1", []
    if source: q += " AND source=?"; a.append(source)
    if kind: q += " AND kind=?"; a.append(kind)
    if since: q += " AND ts>=?"; a.append(since)
    if until: q += " AND ts<=?"; a.append(until)
    if not include_noise: q += " AND is_noise=0"
    if min_severity is not None: q += " AND severity>=?"; a.append(min_severity)
    if ip: q += " AND (src_ip=? OR dst_ip=?)"; a += [ip, ip]
    if domain: q += " AND domain LIKE ?"; a.append(f"%{domain}%")
    if search:
        q += " AND (summary LIKE ? OR domain LIKE ? OR process LIKE ? OR dst_ip LIKE ? OR src_ip LIKE ? OR user LIKE ?)"
        a += [f"%{search}%"] * 6
    q += " ORDER BY ts DESC LIMIT ?"; a.append(int(limit))
    return [_row(r) for r in conn().execute(q, a)]

def raise_alert(rule, severity, title, entity="", description="", event_ids=None, data=None, dedup_window=3600):
    """Create an alert, or if an open/investigating alert with same rule+entity exists within dedup_window,
    bump its count/updated and merge event_ids. Returns alert id."""
    now = time.time(); c = conn()
    if config.DEMO: data = {**(data or {}), "simulated": True}
    r = c.execute("SELECT * FROM alerts WHERE rule=? AND entity=? AND status IN('open','investigating') AND updated>=? "
                  "ORDER BY id DESC LIMIT 1", (rule, entity, now - dedup_window)).fetchone()
    if r:
        ids = (json.loads(r["event_ids"] or "[]") + list(event_ids or []))[-200:]
        c.execute("UPDATE alerts SET updated=?, count=count+1, event_ids=?, severity=MAX(severity,?) WHERE id=?",
                  (now, json.dumps(ids), severity, r["id"])); c.commit()
        return r["id"]
    cur = c.execute("INSERT INTO alerts(ts,updated,rule,severity,title,description,entity,event_ids,data) VALUES(?,?,?,?,?,?,?,?,?)",
                    (now, now, rule, severity, title, description, entity, json.dumps(list(event_ids or [])), json.dumps(data or {})))
    c.commit(); return cur.lastrowid

def query_alerts(status=None, since=None, limit=200, min_severity=None):
    q, a = "SELECT * FROM alerts WHERE 1=1", []
    if status: q += " AND status=?"; a.append(status)
    if since: q += " AND updated>=?"; a.append(since)
    if min_severity is not None: q += " AND severity>=?"; a.append(min_severity)
    q += " ORDER BY (status IN('open','investigating')) DESC, severity DESC, updated DESC LIMIT ?"; a.append(int(limit))
    return [_row(r) for r in conn().execute(q, a)]

def get_alert(aid):
    r = conn().execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone()
    return _row(r) if r else None

def update_alert(aid, status=None, notes=None):
    """Change status/notes; every real change is also appended to alert_history (A3-14: nothing is silently overwritten)."""
    c = conn(); now = time.time()
    cur = c.execute("SELECT status, notes FROM alerts WHERE id=?", (aid,)).fetchone()
    if cur is None: return
    if status and status != cur["status"]:
        c.execute("UPDATE alerts SET status=?, updated=? WHERE id=?", (status, now, aid))
        c.execute("INSERT INTO alert_history(alert_id,ts,field,old,new) VALUES(?,?,?,?,?)", (aid, now, "status", cur["status"], status))
    if notes is not None and notes != (cur["notes"] or ""):
        c.execute("UPDATE alerts SET notes=? WHERE id=?", (notes, aid))
        c.execute("INSERT INTO alert_history(alert_id,ts,field,old,new) VALUES(?,?,?,?,?)", (aid, now, "notes", cur["notes"] or "", notes))
    c.commit()

def alert_history(aid):
    return [dict(r) for r in conn().execute("SELECT ts, field, old, new FROM alert_history WHERE alert_id=? ORDER BY ts, id", (aid,))]

def get_events_by_ids(ids):
    if not ids: return []
    ids = [int(i) for i in ids][:500]
    return [_row(r) for r in conn().execute(f"SELECT * FROM events WHERE id IN({','.join('?'*len(ids))}) ORDER BY ts", ids)]

def record_metric(name, value, labels=None, ts=None):
    c = conn(); c.execute("INSERT INTO metrics VALUES(?,?,?,?)", (ts or time.time(), name, value, json.dumps(labels or {}))); c.commit()

def query_metrics(name, since=None, limit=2000):
    q, a = "SELECT ts,value,labels FROM metrics WHERE name=?", [name]
    if since: q += " AND ts>=?"; a.append(since)
    q += " ORDER BY ts DESC LIMIT ?"; a.append(limit)
    return [{"ts": r[0], "value": r[1], "labels": json.loads(r[2] or "{}")} for r in conn().execute(q, a)][::-1]

def kv_get(ns, key, max_age=None):
    r = conn().execute("SELECT value,ts FROM kv WHERE ns=? AND key=?", (ns, key)).fetchone()
    if not r or (max_age and time.time() - r[1] > max_age): return None
    return json.loads(r[0])

def kv_set(ns, key, value):
    c = conn(); c.execute("INSERT OR REPLACE INTO kv VALUES(?,?,?,?)", (ns, key, json.dumps(value), time.time())); c.commit()

def prune(days):
    cut = time.time() - days * 86400; c = conn()
    c.execute("DELETE FROM events WHERE ts<?", (cut,)); c.execute("DELETE FROM metrics WHERE ts<?", (cut,))
    c.execute("DELETE FROM alerts WHERE updated<? AND status IN('closed','false_positive','resolved')", (cut,))
    c.execute("DELETE FROM alert_history WHERE alert_id NOT IN (SELECT id FROM alerts)")   # history lives as long as its alert
    # caches bounded by age (mailbox_msg kept: it remembers analysed mail so closed alerts never come back) (state namespaces like baselines & allowlists are kept)
    c.execute("DELETE FROM kv WHERE ns IN('intel_rdns','intel_asn','intel_online','intel_fcrdns') AND ts<?", (cut,))
    c.commit()
