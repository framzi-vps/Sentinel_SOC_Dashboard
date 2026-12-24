"""Connections collector (psutil, no root) — flows, listeners, bandwidth.

Polls psutil.net_connections(kind='inet') every POLL_S (3s). Tracks flows keyed (proto, laddr, raddr, pid).
Events (source='connections'):
  conn_new    : new ESTABLISHED tcp flow / connected udp socket. direction 'in' (local port is one of our
                listening ports), 'out', or 'local' (loopback both ends -> is_noise=1). src_* = initiator.
                fields: src_ip/src_port/dst_ip/dst_port, proto, process, pid, user, summary ("firefox → 1.2.3.4:443")
                data: {exe, exe_deleted?, exe_replaced?, exe_unreadable?, cmdline (<=300 chars, secrets redacted at
                collection — see redact_cmdline), status, country, blocklists[], local, remote, baseline?, noise_reason?}
                exe is read from /proc/<pid>/exe on every new flow/listener (psutil hides ' (deleted)'): a binary deleted
                after start keeps the ' (deleted)' suffix and sets exe_deleted=True (+ exe_replaced=True if a root-owned,
                non-writable file now sits at that path, e.g. after a package upgrade); when the link can't be read
                (other user's process, unknown pid, process gone) exe is null and exe_unreadable=True.
                severity 0, or 3 if the remote IP is on a blocklist. When intel feeds/country DB finish loading
                (after startup or a refresh), open flows are re-checked; a flow that turns out blocklisted is
                re-emitted as conn_new with data.reenriched=True (and country filled in on /live).
  conn_listen : new listening socket (tcp LISTEN, or udp bound outside the ephemeral port range).
                severity 1; 2 if bound to 0.0.0.0/:: by a non-system service. Listeners present at startup are
                recorded with severity 0 and data.baseline=True. data: {exe + exe_* markers as above, cmdline, public, baseline}
Metrics (every poll): net.bytes_sent, net.bytes_recv (bytes/s, per-NIC net_io_counters deltas summed over physical NICs
  only — loopback and VPN/virtual interfaces excluded, see wan_interfaces(); labels.ifaces lists them), net.conn_count.

HTTP endpoints (Blueprint "traffic", mounted at /api/traffic), all GET, JSON:
  /api/traffic/live
      -> {"connections": [{process, pid, user, proto, local, remote, local_ip, local_port, remote_ip, remote_port,
                            direction, status, country, blocklists[], age_s, is_noise}],
          "count": int, "by_process": [{key,count}], "by_remote": [{key,count}]}
      params: noise=1 to include loopback/noise flows (default excluded)
  /api/traffic/top?since=<epoch|seconds-ago>&by=process|remote|port|country&noise=0|1&limit=20
      -> [{key, count}]  aggregated from conn_new events (default since = last 1h; since<1e9 is "seconds ago")
  /api/traffic/listeners
      -> [{proto, ip, port, address, process, pid, user, exe, exe_deleted, exe_unreadable, public (bool), first_seen,
           baseline}]
  /api/traffic/bandwidth?since=<epoch|seconds-ago>
      -> {"sent": [[ts, bytes_per_s], ...], "recv": [[ts, v], ...], "conns": [[ts, n], ...]}  (<=600 points; ranges >30 min are
         averaged in SQL into epoch-aligned buckets of 15 s..1 d, completed buckets cached)
  /api/traffic/interfaces
      -> [{name, isup, speed_mbps, mtu, addresses:[{family, address, netmask}], bytes_sent, bytes_recv,
           packets_sent, packets_recv, errin, errout, dropin, dropout}]
  /api/traffic/processes
      -> [{process, pid, user, conns, remotes}]  current per-process connection / distinct remote-host counts
         (per-process bandwidth needs root, so not available)
"""
import ipaddress, json, logging, math, os, re, socket, sys, threading, time

from collections import namedtuple

import psutil
from flask import Blueprint, jsonify, request

from core import db, registry
from detectors import bandwidth

log = logging.getLogger("connections")
NAME = "collectors.connections"
POLL_S = 3.0
CLOSED_TTL = 120.0
MAX_FLOWS = 20000
MAX_PROC_CACHE = 2000
SYSTEM_SERVICES = {
    "systemd", "systemd-resolved", "systemd-networkd", "systemd-timesyncd", "cupsd", "cups-browsed", "avahi-daemon",
    "chronyd", "ntpd", "dnsmasq", "networkmanager", "rpcbind", "rpc.statd", "dhclient", "dhcpcd", "connmand",
    "nm-dispatcher", "wpa_supplicant", "kdeconnectd", "minissdpd", "sshd", "exim4", "master", "named", "unbound",
}

_lock = threading.Lock()
_flows = {}          # key -> flow dict (closed flows kept CLOSED_TTL s)
_listeners = {}      # (proto, ip, port) -> listener dict
_proc_cache = {}     # pid -> (create_time, info dict)
_state = {"last_poll": 0.0, "polls": 0, "errors": 0, "last_error": "", "started": False, "io": None,
          "intel_sig": None}

try:
    with open("/proc/sys/net/ipv4/ip_local_port_range") as _f:
        EPH_LO = int(_f.read().split()[0])
except Exception:
    EPH_LO = 32768 if sys.platform.startswith("linux") else 49152      # macOS/Windows use the IANA range


# ---------------------------------------------------------------- helpers
def _is_loopback(ip):
    try: return ipaddress.ip_address(ip.split("%")[0]).is_loopback
    except Exception: return False

def _norm_ip(ip):
    # ::ffff:1.2.3.4 -> 1.2.3.4
    if ip and ip.startswith("::ffff:") and "." in ip: return ip[7:]
    return ip

def _fmt(ip, port):
    return f"[{ip}]:{port}" if ip and ":" in ip else f"{ip}:{port}"

# ---- argv redaction (secrets on command lines must never reach the DB)
_SECRET_WORDS = r"pass(?:word|wd|phrase)?|pwd|secret|token|api[-_]?key|apikey|access[-_]?key|auth(?:orization)?|" \
                r"cred(?:ential)?s?|private[-_]?key|session|cookie|bearer|client[-_]?secret|sig(?:nature)?|key"
_RX_KV = re.compile(r"(?i)^(-{0,2}[\w.-]*(?:%s)[\w.-]*[=:])(.+)$" % _SECRET_WORDS)    # --password=x, token=x, KEY:x
_RX_FLAG = re.compile(r"(?i)^-{1,2}[\w.-]*(?:%s)[\w.-]*$" % _SECRET_WORDS)            # --password <x>, --token <x>
_RX_HDR = re.compile(r"(?i)^(authorization|proxy-authorization|cookie|x-[\w-]*(?:token|key|auth)[\w-]*)\s*:")
_RX_URL_CRED = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/@\s:]+:[^/@\s]+@")             # scheme://user:pass@
_RX_QUERY = re.compile(r"(?i)([?&;](?:[\w.-]*(?:%s)[\w.-]*)=)[^&;#\s]+" % _SECRET_WORDS)  # ?token=x
_RX_INLINE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_RX_TOKENLIKE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|"
                           r"AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)")
R = "[REDACTED]"

def redact_cmdline(argv, maxlen=300):
    """Return a display command line with likely secrets replaced by [REDACTED] (applied at collection time).
    Handles --password=x / --password x / -pSECRET (mysql-style) / -H 'Authorization: ...' / user:pass@ URLs /
    ?token= query params / bearer tokens / well-known token formats (ghp_, xox*, sk-, AKIA, JWT)."""
    argv = [str(a) for a in (argv or [])][:64]
    out, redact_next = [], False
    for i, a in enumerate(argv):
        if redact_next:
            out.append(R); redact_next = False; continue
        if i > 0:
            if len(a) > 2 and a.startswith("-p") and a[2] != "-": out.append("-p" + R); continue   # mysql -pSECRET
            m = _RX_KV.match(a)
            if m and not a.startswith(("http://", "https://")): out.append(m.group(1) + R); continue
            if _RX_FLAG.match(a): out.append(a); redact_next = True; continue
            if _RX_HDR.match(a): out.append(a.split(":", 1)[0] + ": " + R); continue
            if a in ("-u", "--user") and i + 1 < len(argv) and ":" in argv[i + 1]:  # curl -u user:pass
                out.append(a); redact_next = True; continue
        a = _RX_URL_CRED.sub(lambda m: m.group(1) + R + "@", a)
        a = _RX_QUERY.sub(lambda m: m.group(1) + R, a)
        a = _RX_INLINE.sub(lambda m: m.group(1) + " " + R, a)
        a = _RX_TOKENLIKE.sub(R, a)
        out.append(a)
    return " ".join(out)[:maxlen]

# ---- which interfaces count as "host bandwidth"
_VIRTUAL_PREFIX = ("lo", "utun", "awdl", "llw", "bridge", "gif", "stf", "tun", "tap", "wg", "nordlynx", "nordtun", "proton", "tailscale", "zt", "ppp", "ipsec",
                   "vti", "gre", "sit", "docker", "br-", "virbr", "veth", "vnet", "lxc", "lxd", "cni", "flannel",
                   "cali", "kube", "vmnet", "vboxnet", "dummy", "ifb", "bond", "team")
SYS_NET = "/sys/class/net"

def _is_physical(name):
    try: return os.path.exists(os.path.join(SYS_NET, name, "device"))
    except Exception: return False

def wan_interfaces(pernic):
    """Interfaces whose bytes are summed into net.bytes_sent/recv. Physical NICs only (have /sys/class/net/X/device):
    this excludes loopback (the dashboard polling itself, local DNS stub) and virtual interfaces, so a VPN tunnel is
    not counted on top of the physical NIC that carries its encrypted packets. Fallback when sysfs shows no
    physical NIC (containers): every interface not matching a known loopback/virtual prefix."""
    names = [n for n in pernic if n != "lo"]
    phys = [n for n in names if _is_physical(n)]
    if phys: return phys
    return [n for n in names if not n.lower().startswith(_VIRTUAL_PREFIX)]

PROC = "/proc"
_DELETED = " (deleted)"

def read_exe(pid, p=None):
    """Executable of pid -> {"exe": path|None, "exe_deleted": bool, "exe_replaced": bool, "exe_unreadable": bool}.
    Reads /proc/<pid>/exe directly because psutil.Process.exe() strips the kernel's ' (deleted)' suffix, which would
    hide a binary deleted after start. A deleted exe keeps the suffix in `exe` and sets exe_deleted; exe_replaced is
    set when a root-owned, non-writable file now sits at the original path (typical after a package upgrade).
    exe_unreadable=True when the link can't be read (another user's process, no pid, process gone)."""
    out = {"exe": None, "exe_deleted": False, "exe_replaced": False, "exe_unreadable": False}
    if not pid:
        out["exe_unreadable"] = True; return out
    raw = None
    try:
        if not os.path.isdir(PROC): raise OSError("no procfs")
        raw = os.readlink(f"{PROC}/{int(pid)}/exe").split("\x00")[0] or None
    except (PermissionError, FileNotFoundError, ProcessLookupError):
        raw = None
    except OSError:
        if p is not None and not os.path.isdir(PROC):     # no procfs (non-Linux): ask psutil
            try: raw = p.exe() or None
            except Exception: raw = None
    if not raw:
        out["exe_unreadable"] = True; return out
    out["exe"] = raw
    if raw.endswith(_DELETED) and not os.path.lexists(raw):
        out["exe_deleted"] = True
        try:
            st = os.stat(raw[:-len(_DELETED)])
            out["exe_replaced"] = st.st_uid == 0 and not (st.st_mode & 0o022)
        except OSError:
            pass
    return out

def _blank_info():
    return dict({"process": None, "user": None, "cmdline": None}, **read_exe(None))

def _proc_info(pid):
    """Process name/user/cmdline (cached per pid+create_time) plus a fresh read of the exe link on every call (the
    binary can be deleted or replaced while the process runs; one readlink per *new* flow/listener is cheap)."""
    if not pid: return _blank_info()
    try:
        p = psutil.Process(pid); ct = p.create_time()
        c = _proc_cache.get(pid)
        if c and c[0] == ct:
            base = c[1]
        else:
            with p.oneshot():
                base = {"process": p.name(), "user": None, "cmdline": None}
                try: base["user"] = p.username()
                except Exception: pass
                try: base["cmdline"] = redact_cmdline(p.cmdline()) or None
                except Exception: pass
            if len(_proc_cache) >= MAX_PROC_CACHE: _proc_cache.clear()
            _proc_cache[pid] = (ct, base)
        return dict(base, **read_exe(pid, p))
    except Exception:
        return _blank_info()

def _exe_data(pi):
    """The exe fields every connection/listener event carries (markers only when true, to keep rows small)."""
    d = {"exe": pi.get("exe")}
    for k in ("exe_deleted", "exe_replaced", "exe_unreadable"):
        if pi.get(k): d[k] = True
    return d

def _intel():
    try:
        from intel import reputation
        return reputation
    except Exception:
        return None

def _botfilter():
    try:
        from detectors import botfilter
        return botfilter
    except Exception:
        return None

def _enrich(ip, rep):
    country, bl = None, []
    if rep and ip and not _is_loopback(ip):
        try: country = rep.country(ip)
        except Exception: pass
        try: bl = list(rep.is_bad_ip(ip) or [])
        except Exception: pass
    return country, bl

def _intel_sig(rep):
    """Changes when intel feeds / the country DB finish (re)loading (they load async after startup)."""
    try:
        st = rep.status() if rep else {}
        return (st.get("feeds_loaded"), st.get("country_db"))
    except Exception:
        return None

def _reenrich(rep, now):
    """Re-check open flows against intel after feeds load, so flows first seen before intel was ready (e.g. the
    startup baseline) still get country + blocklist hits. Newly blocklisted flows are re-emitted as conn_new."""
    out = []
    with _lock:
        flows = [f for f in _flows.values() if "closed" not in f]
    for f in flows:
        country, bl = _enrich(f["remote_ip"], rep)
        new_bl = [b for b in bl if b not in (f["blocklists"] or [])]
        with _lock:
            if country: f["country"] = country
            if new_bl: f["blocklists"] = list(f["blocklists"] or []) + new_bl; f["is_noise"] = 0
        if new_bl:
            lip, lport, rip, rport = f["local_ip"], f["local_port"], f["remote_ip"], f["remote_port"]
            who = f["process"] or (f"pid {f['pid']}" if f["pid"] else "?")
            if f["direction"] == "in": src, sp, dst, dp, summ = rip, rport, lip, lport, f"{_fmt(rip, rport)} → {who} :{lport}"
            else: src, sp, dst, dp, summ = lip, lport, rip, rport, f"{who} → {_fmt(rip, rport)}"
            summ += f"  [BLOCKLISTED: {', '.join(f['blocklists'])}]"
            out.append(("conn_new", dict(severity=3, direction=f["direction"], src_ip=src, src_port=sp, dst_ip=dst,
                        dst_port=dp, proto=f["proto"], process=f["process"], pid=f["pid"], user=f["user"], summary=summ,
                        data={**(f.get("exe_data") or {"exe": None, "exe_unreadable": True}), "cmdline": f.get("cmdline"),
                              "status": f["status"], "country": f["country"], "blocklists": f["blocklists"],
                              "local": _fmt(lip, lport), "remote": _fmt(rip, rport), "reenriched": True,
                              "first_seen": f["first_seen"]})))
    return out

def _emit(kind, ev, bf):
    """Run botfilter then insert."""
    if bf is not None:
        try:
            noise, reason = bf.classify(dict(ev, source="connections", kind=kind))
            if noise:
                ev["is_noise"] = 1
                ev.setdefault("data", {})["noise_reason"] = reason
        except Exception:
            pass
    try:
        return db.insert_event("connections", kind, **ev)
    except Exception as e:
        log.debug("insert failed: %s", e)


# own tuple type: psutil's private sconn moved between versions (psutil._common -> psutil._ntuples)
SConn = namedtuple("SConn", "fd family type laddr raddr status pid")
Addr = namedtuple("Addr", "ip port")


def _get_conns():
    try:
        return psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        out = []
        for p in psutil.process_iter(["pid"]):
            try:
                for c in p.net_connections(kind="inet"):
                    out.append(SConn(c.fd, c.family, c.type, c.laddr, c.raddr, c.status, p.pid))
            except Exception:
                continue
        return out


# ---------------------------------------------------------------- poll
def _poll(first):
    now = time.time()
    conns = _get_conns()
    rep, bf = _intel(), _botfilter()

    # ---- listeners
    cur_listen = {}
    for c in conns:
        if not c.laddr: continue
        proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
        if proto == "tcp" and c.status != psutil.CONN_LISTEN: continue
        if proto == "udp" and (c.raddr or c.laddr.port >= EPH_LO): continue
        cur_listen[(proto, _norm_ip(c.laddr.ip), c.laddr.port)] = c.pid
    listen_ports = {(k[0], k[2]) for k in cur_listen}

    new_events = []
    with _lock:
        for k, pid in cur_listen.items():
            if k in _listeners:
                _listeners[k]["seen"] = now
                if pid and not _listeners[k]["pid"]: _listeners[k]["pid"] = pid
                continue
            proto, ip, port = k
            pi = _proc_info(pid)
            public = ip in ("0.0.0.0", "::", "") or not (_is_loopback(ip))
            wildcard = ip in ("0.0.0.0", "::", "")
            l = {"proto": proto, "ip": ip, "port": port, "address": _fmt(ip, port), "pid": pid,
                 "process": pi["process"], "user": pi["user"], "exe": pi["exe"], "public": public,
                 "exe_deleted": bool(pi.get("exe_deleted")), "exe_unreadable": bool(pi.get("exe_unreadable")),
                 "first_seen": now, "seen": now, "baseline": first}
            _listeners[k] = l
            if first: sev = 0
            elif wildcard and (pi["process"] or "").lower() not in SYSTEM_SERVICES: sev = 2
            else: sev = 1
            who = pi["process"] or "unknown process"
            ev = dict(severity=sev, direction="in", proto=proto, dst_ip=ip, dst_port=port, process=pi["process"],
                      pid=pid, user=pi["user"], is_noise=0 if public else 1,
                      summary=f"{who} listening on {proto}/{_fmt(ip, port)}",
                      data=dict(_exe_data(pi), cmdline=pi["cmdline"], public=public, baseline=first))
            new_events.append(("conn_listen", ev))
        for k in [k for k, l in _listeners.items() if now - l["seen"] > CLOSED_TTL and k not in cur_listen]:
            del _listeners[k]
        for k in _listeners:
            if k not in cur_listen: _listeners[k].setdefault("closed", now)
            else: _listeners[k].pop("closed", None)

        # ---- flows
        seen = set()
        for c in conns:
            if not c.raddr or not c.laddr: continue
            proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
            if proto == "tcp" and c.status != psutil.CONN_ESTABLISHED: continue
            lip, lport = _norm_ip(c.laddr.ip), c.laddr.port
            rip, rport = _norm_ip(c.raddr.ip), c.raddr.port
            key = (proto, lip, lport, rip, rport, c.pid)
            seen.add(key)
            f = _flows.get(key)
            if f:
                f["seen"] = now; f.pop("closed", None)
                continue
            if len(_flows) >= MAX_FLOWS: continue
            pi = _proc_info(c.pid)
            if _is_loopback(lip) and _is_loopback(rip): direction = "local"
            elif (proto, lport) in listen_ports: direction = "in"
            else: direction = "out"
            country, bl = _enrich(rip, rep)
            f = {"proto": proto, "local_ip": lip, "local_port": lport, "remote_ip": rip, "remote_port": rport,
                 "pid": c.pid, "process": pi["process"], "user": pi["user"], "direction": direction,
                 "status": c.status if proto == "tcp" else "UDP", "country": country, "blocklists": bl,
                 "first_seen": now, "seen": now, "is_noise": 1 if direction == "local" else 0,
                 "exe_data": _exe_data(pi), "cmdline": pi["cmdline"]}
            _flows[key] = f
            who = pi["process"] or (f"pid {c.pid}" if c.pid else "?")
            if direction == "in":
                src, sp, dst, dp = rip, rport, lip, lport
                summary = f"{_fmt(rip, rport)} → {who} :{lport}"
            else:
                src, sp, dst, dp = lip, lport, rip, rport
                summary = f"{who} → {_fmt(rip, rport)}"
            data = {**_exe_data(pi), "cmdline": pi["cmdline"], "status": f["status"], "country": country,
                    "blocklists": bl, "local": _fmt(lip, lport), "remote": _fmt(rip, rport)}
            if first: data["baseline"] = True
            if bl: summary += f"  [BLOCKLISTED: {', '.join(bl)}]"
            ev = dict(severity=3 if bl else 0, direction=direction, src_ip=src, src_port=sp, dst_ip=dst, dst_port=dp,
                      proto=proto, process=pi["process"], pid=c.pid, user=pi["user"], summary=summary,
                      is_noise=f["is_noise"], data=data)
            new_events.append(("conn_new", ev, f))
        for k, f in list(_flows.items()):
            if k not in seen:
                f.setdefault("closed", now)
                if now - f["closed"] > CLOSED_TTL: del _flows[k]
        established = sum(1 for f in _flows.values() if "closed" not in f)

    sig = _intel_sig(rep)
    if sig != _state["intel_sig"]:
        if _state["intel_sig"] is not None or not first:
            try: new_events += _reenrich(rep, now)
            except Exception as e: log.debug("reenrich: %s", e)
        _state["intel_sig"] = sig

    for item in new_events:
        kind, ev = item[0], item[1]
        _emit(kind, ev, bf)
        if len(item) > 2 and ev.get("is_noise"): item[2]["is_noise"] = 1

    # ---- metrics
    try:
        per = psutil.net_io_counters(pernic=True) or {}
        nics = wan_interfaces(per)
        cur = {n: (per[n].bytes_sent, per[n].bytes_recv) for n in nics}
        prev = _state["io"]
        if prev:
            dt = max(now - prev[0], 0.001); sent = recv = 0
            for n, (s, r) in cur.items():
                p = prev[1].get(n)
                if p is None: continue          # interface just appeared: no baseline yet
                sent += max(s - p[0], 0); recv += max(r - p[1], 0)   # counter reset -> 0, not negative
            labels = {"ifaces": sorted(cur)}
            db.record_metric("net.bytes_sent", sent / dt, labels, ts=now)
            db.record_metric("net.bytes_recv", recv / dt, labels, ts=now)
            bandwidth.observe(sent / dt, recv / dt, now)
        _state["io"] = (now, cur)
        db.record_metric("net.conn_count", established, ts=now)
    except Exception as e:
        log.debug("metrics: %s", e)
    _state["last_poll"] = now; _state["polls"] += 1


def _loop():
    first = True
    while True:
        t0 = time.time()
        try:
            _poll(first); first = False
            with _lock: n = len(_flows)
            registry.health.set(NAME, True, f"{n} flows tracked, {len(_listeners)} listeners")
        except Exception as e:
            _state["errors"] += 1; _state["last_error"] = str(e)
            log.exception("poll failed")
            registry.health.set(NAME, False, f"poll error: {e}")
        time.sleep(max(POLL_S - (time.time() - t0), 1.0))


def start():
    if _state["started"]: return
    _state["started"] = True
    threading.Thread(target=_loop, name="conn-collector", daemon=True).start()


def status():
    age = time.time() - _state["last_poll"] if _state["last_poll"] else None
    with _lock:
        n = len(_flows); est = sum(1 for f in _flows.values() if "closed" not in f); nl = len(_listeners)
    ok = _state["started"] and age is not None and age < POLL_S * 5
    detail = (f"{est} established / {n} tracked flows, {nl} listeners, last poll {age:.1f}s ago"
              if age is not None else "not polled yet")
    if _state["last_error"]: detail += f"; last error: {_state['last_error'][:120]}"
    return {"ok": bool(ok), "detail": detail, "flows": n, "established": est, "listeners": nl,
            "last_poll_age": age, "polls": _state["polls"], "errors": _state["errors"]}


# ---------------------------------------------------------------- HTTP
bp = Blueprint("traffic", __name__)

def _since(default=3600):
    v = request.args.get("since")
    try: v = float(v) if v not in (None, "") else None
    except ValueError: v = None
    if v is None: return time.time() - default
    return time.time() - v if v < 1e9 else v

def _counts(rows, keyf, limit=10):
    c = {}
    for r in rows:
        k = keyf(r)
        if k: c[k] = c.get(k, 0) + 1
    return [{"key": k, "count": n} for k, n in sorted(c.items(), key=lambda x: -x[1])[:limit]]

@bp.get("/live")
def live():
    noise = request.args.get("noise") == "1"
    now = time.time()
    with _lock:
        flows = [dict(f) for f in _flows.values() if "closed" not in f and (noise or not f["is_noise"])]
    out = []
    for f in flows:
        out.append({"process": f["process"], "pid": f["pid"], "user": f["user"], "proto": f["proto"],
                    "local": _fmt(f["local_ip"], f["local_port"]), "remote": _fmt(f["remote_ip"], f["remote_port"]),
                    "local_ip": f["local_ip"], "local_port": f["local_port"], "remote_ip": f["remote_ip"],
                    "remote_port": f["remote_port"], "direction": f["direction"], "status": f["status"],
                    "country": f["country"], "blocklists": f["blocklists"], "age_s": round(now - f["first_seen"], 1),
                    "is_noise": f["is_noise"]})
    out.sort(key=lambda x: (-len(x["blocklists"] or []), x["direction"] != "in", x["age_s"]))
    return jsonify({"connections": out, "count": len(out),
                    "by_process": _counts(out, lambda r: r["process"] or (f"pid {r['pid']}" if r["pid"] else "unknown")),
                    "by_remote": _counts(out, lambda r: r["remote_ip"])})

_TOP_EXPR = {
    "process": "COALESCE(process, 'unknown')",
    "remote": "CASE WHEN direction='in' THEN src_ip ELSE dst_ip END",
    "port": "CAST(dst_port AS TEXT)",
    "country": "COALESCE(json_extract(data, '$.country'), 'unknown')",
}

@bp.get("/top")
def top():
    by = request.args.get("by", "process")
    expr = _TOP_EXPR.get(by)
    if not expr: return jsonify({"error": f"by must be one of {list(_TOP_EXPR)}"}), 400
    try: limit = max(1, min(int(request.args.get("limit", 20)), 200))
    except ValueError: limit = 20
    q = (f"SELECT {expr} AS k, COUNT(*) AS n FROM events WHERE source='connections' AND kind='conn_new' AND ts>=?"
         + ("" if request.args.get("noise") == "1" else " AND is_noise=0")
         + " GROUP BY k ORDER BY n DESC LIMIT ?")
    rows = db.conn().execute(q, (_since(), limit)).fetchall()
    return jsonify([{"key": r[0], "count": r[1]} for r in rows if r[0] is not None])

@bp.get("/listeners")
def listeners():
    with _lock:
        ls = [dict(l) for l in _listeners.values() if "closed" not in l]
    for l in ls: l.pop("seen", None)
    ls.sort(key=lambda l: (not l["public"], l["proto"], l["port"]))
    return jsonify(ls)

_SPANS = (15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 21600, 43200, 86400)
_bw_cache = {}       # (name, span) -> {"lo": first bucket covered, "upto": next uncached bucket, "b": {bucket: (sum, n)}}
_bw_lock = threading.Lock()
MAX_BW_CACHE = 16

def _series(name, since, maxpts=600, now=None):
    """Points for a metric since `since`, at most ~maxpts. Short ranges return raw rows; longer ranges are averaged in
    SQL into epoch-aligned buckets. Completed buckets are cached and only the newest bucket is re-aggregated on
    each poll, so a dashboard refreshing every 5 s costs one small indexed range scan instead of a full-window read."""
    now = now or time.time()
    rng = max(now - since, 1.0)
    if rng / POLL_S <= maxpts:
        rows = db.conn().execute("SELECT ts, value FROM metrics WHERE name=? AND ts>=? ORDER BY ts LIMIT ?",
                                 (name, since, maxpts * 2)).fetchall()
        return [[round(r[0], 1), round(r[1], 1)] for r in rows]
    span = next((s for s in _SPANS if rng / s <= maxpts), _SPANS[-1])
    first_b = int(since // span); cur_b = int(now // span)
    agg_q = ("SELECT CAST(ts/? AS INTEGER) b, SUM(value), COUNT(*) FROM metrics WHERE name=? AND ts>=? AND ts<? "
             "GROUP BY b")
    with _bw_lock:
        c = _bw_cache.get((name, span))
        if c is None or c["lo"] > first_b:
            c = {"lo": first_b, "upto": first_b, "b": {}}
        if c["upto"] < cur_b:                           # aggregate newly completed buckets once
            for b, s, n in db.conn().execute(agg_q, (span, name, c["upto"] * span, cur_b * span)):
                c["b"][b] = (s, n)
            c["upto"] = cur_b
        for b in [b for b in c["b"] if b < first_b - 1]: del c["b"][b]   # keep the window bounded
        c["lo"] = max(c["lo"], first_b - 1)
        _bw_cache[(name, span)] = c
        if len(_bw_cache) > MAX_BW_CACHE: _bw_cache.pop(next(iter(_bw_cache)))
        buckets = {b: v for b, v in c["b"].items() if b >= first_b}
    for b, s, n in db.conn().execute(agg_q, (span, name, cur_b * span, now + 1)):   # current (partial) bucket
        buckets[b] = (s, n)
    return [[round((b + 0.5) * span, 1), round(s / n, 1)] for b, (s, n) in sorted(buckets.items()) if n]

@bp.get("/bandwidth")
def bandwidth():
    s = _since()
    return jsonify({"sent": _series("net.bytes_sent", s), "recv": _series("net.bytes_recv", s),
                    "conns": _series("net.conn_count", s)})

@bp.get("/interfaces")
def interfaces():
    stats = psutil.net_if_stats(); addrs = psutil.net_if_addrs()
    try: io = psutil.net_io_counters(pernic=True)
    except Exception: io = {}
    fam = {socket.AF_INET: "ipv4", socket.AF_INET6: "ipv6", getattr(psutil, "AF_LINK", 17): "mac"}
    out = []
    for name in sorted(set(stats) | set(addrs)):
        st = stats.get(name); c = io.get(name)
        out.append({"name": name, "isup": bool(st and st.isup), "speed_mbps": st.speed if st else None,
                    "mtu": st.mtu if st else None,
                    "addresses": [{"family": fam.get(a.family, str(a.family)), "address": a.address, "netmask": a.netmask}
                                  for a in addrs.get(name, [])],
                    **({k: getattr(c, k) for k in ("bytes_sent", "bytes_recv", "packets_sent", "packets_recv",
                                                   "errin", "errout", "dropin", "dropout")} if c else {})})
    return jsonify(out)

@bp.get("/processes")
def processes():
    with _lock:
        flows = [f for f in _flows.values() if "closed" not in f and not f["is_noise"]]
    agg = {}
    for f in flows:
        k = (f["process"] or "unknown", f["pid"])
        a = agg.setdefault(k, {"process": k[0], "pid": k[1], "user": f["user"], "conns": 0, "remotes": set()})
        a["conns"] += 1; a["remotes"].add(f["remote_ip"])
    out = [dict(a, remotes=len(a["remotes"])) for a in agg.values()]
    out.sort(key=lambda a: -a["conns"])
    return jsonify(out)
