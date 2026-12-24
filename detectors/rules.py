"""Detection rules engine (stateful sliding windows over the event bus).

The bus subscriber only enqueues (bounded queue, never blocks the collectors); one worker thread evaluates the cheap
in-memory rules and a second "heavy" worker runs phishing.analyzer.analyze_domain off-thread (results cached 1h).
Alerts go through db.raise_alert(rule, severity, title, entity, description, event_ids, data) where data has:
  {"mitre": "T1110", "mitre_name": "...", "rule_name": "...", "evidence": {...}}
Rule enabled flags persist in kv ns="detect" key="rules_enabled".

RULES (id: default severity, MITRE)
  ssh_bruteforce          high(3) T1110  >=5 ssh_failed from one IP in 5 min; also >=10 from one /24 (v4) or /64 (v6)
                                         using >=2 addresses, and >=20 against one user from >=3 sources in 10 min
                                         (distributed); CRITICAL(4) T1078 if ssh_success follows from that IP/prefix.
                                         Secondary PAM lines of one attempt (data.dup=true) are evidence, not counted.
  local_auth_bruteforce   medium(2) T1110  >=3 sudo_failed/login_failed for one user in 5 min (dup lines not counted)
  privilege_change        high(3) T1136/T1548  user_added; sudo by a user never seen using sudo (baseline: sudo group)
  port_scan               medium(2) T1046  syn_in from one src to >=10 distinct ports in 60s; or >=10 inbound conn_new ports
  blocklisted_ip          high(3) T1071  event with data.blocklists and a remote IP (critical if outbound + high-confidence
                                         feed; medium for noisy lists only (ipsum/cins/et); low for VPN daemons)
  blocklisted_domain      high(3) T1071  event with data.blocklists and a domain
  new_listener            high(3) TA0011 conn_listen on any non-loopback address (wildcard, LAN, VPN or public IP)
                                         for a proto/port not in the listener baseline. Tactic-level mapping: a listener
                                         shows exposure / a possible bind shell, not a specific ATT&CK technique.
  suspicious_port_outbound high(3) T1571 outbound to 4444, 1337, 31337, 6667, 23, 5555, 9001, ...
  beaconing               medium(2) T1071  same process -> same remote IP, >=8 new conns, interval >=20s, jitter<=20%
                                         (startup-snapshot events ignored; low(1) for Google/Anthropic/GitHub-owned nets)
  dga_like_domain         low(1)/medium(2) T1568  high-entropy random-looking labels; NXDOMAIN burst >=20 in 2 min
  phishing_domain         medium(2)/high(3) T1566  offline analyzer verdict suspicious/malicious for newly seen dns_query
                                         domains (phish_scan events from phish/mailbox are skipped: the analyzer already
                                         raised "phishing_analysis")
  unusual_process_network high(3)  network activity by an exe in /tmp, /dev/shm, /var/tmp (TA0002 Execution, tactic
                                         level), a deleted exe (T1070.004 File Deletion; not when data.exe_replaced shows a package
                                         upgrade put a trusted root-owned binary back at the same path), or a process named like a system
                                         daemon running from a non-system path (T1036.005 Match Legitimate Name/Location)
  phishing_analysis       low(1)..high(3) T1566  raised by phishing.analyzer (not by this engine); registered here so
                                         it shows on the Rules page and can be toggled (analyzer reads RULES[..]["enabled"])
  dns_tunnel              medium(2) T1071.004  >=40 unique long/high-entropy subdomains of one parent in 5 min, or a
                                         single query name >100 chars / label >=50 chars of random-looking data
  persistence             low(1)..critical(4) TA0003  persist_* events: cron T1053.003, systemd T1543.002, autostart
                                         T1547.013, shell rc T1546.004 (low), authorized_keys T1098.004 (high),
                                         /etc/ld.so.preload + new LD_PRELOAD env T1574.006 (high); +1 if suspicious
                                         content; dpkg-owned file changed during an upgrade -> info(0); removals: event only.
Noise events (is_noise=1) are skipped, except: blocklisted_* and unusual_process_network (always evaluated);
suspicious_port_outbound (evaluated unless the noise came from the user's allowlist); DGA / phishing / tunnel rules
for multi-tenant hosting names (botfilter.is_multi_tenant: cloudfront.net, storage.googleapis.com, github.io, ...);
port_scan from a verified research scanner (counted at low severity; unverified PTR claims get normal severity).

MITRE notes: blocklisted_* -> T1071 is a generic "traffic with known-bad infrastructure" mapping; beaconing T1071
reflects periodic application-layer C2. Mappings are only as specific as the evidence the rule actually sees.
Known gaps (no telemetry for them yet): persistence (T1053 cron/timers, T1543 systemd units, T1547 autostart,
T1098.004 authorized_keys), exfiltration volume (T1048/T1041), LD_PRELOAD hijack (T1574.006). These need a
file-integrity / per-process byte-count collector; see README of the detectors package.

HTTP (blueprint "detect", mounted at /api/detect):
  GET    /api/detect/rules
         -> [{id, name, description, severity, mitre, mitre_name, enabled, hits (since start), alerts (total in DB),
              open (open+investigating), last (ts of last alert or null)}]
  POST   /api/detect/rules/<id>   body {"enabled": bool}  -> the rule object (404 unknown id)
  GET    /api/detect/stats?since=<epoch>  (default now-24h)
         -> {since, total, by_rule:{rule:n}, by_severity:{"0".."4":n}, by_status:{status:n},
             timeline:[{ts:<hour epoch>, count, by_severity:{sev:n}}], engine:{processed, dropped, queue, heavy_queue}}
  GET    /api/detect/allowlist             -> {"patterns": [...]}    (botfilter user allowlist; matches => noise)
  POST   /api/detect/allowlist  {"pattern": "*.example.com"} (or {"patterns":[...]}) -> {"patterns": [...], "matched_24h": n}
         400 {"error": ...} for over-broad patterns ('*', '0.0.0.0/0', 'proc:*', 'port:443', '*.com', ...).
         {"pattern": ..., "dry_run": true} -> {"pattern", "matched_24h"} without saving (preview the blast radius).
  DELETE /api/detect/allowlist  {"pattern": "..."} or ?pattern=...  -> {"patterns": [...]}
         pattern forms: IP, CIDR, glob on domain/IP, "proc:<glob>", "port:<n>"
  GET    /api/detect/noise                 -> botfilter.stats(): {total, noise, by_reason, scanners, scanner_hits}
  GET    /api/detect/baseline/listeners    -> {"ports": ["tcp/22", ...]}
  POST   /api/detect/baseline/listeners {"port": 8080, "proto": "tcp"}  -> accept a listener (no more alerts)
  DELETE /api/detect/baseline/listeners {"port": 8080, "proto": "tcp"}  -> {"ports": [...]}

Python helpers: start(), status(), process(event) (synchronous evaluation, used by tests), flush(timeout).
"""
import inspect, ipaddress, logging, math, queue, re, statistics, threading, time
from collections import Counter, OrderedDict, deque
try: import grp
except ImportError: grp = None                 # Windows

from flask import Blueprint, jsonify, request

from core import bus, config, db, registry
from . import botfilter

log = logging.getLogger("detect")
NAME = "detectors.rules"

RULES = OrderedDict((r["id"], r) for r in [
    dict(id="ssh_bruteforce", name="SSH brute force", severity=3, mitre="T1110", mitre_name="Brute Force",
         description="5+ failed SSH logins from one IP within 5 minutes; critical if a success from that IP follows."),
    dict(id="local_auth_bruteforce", name="Local auth brute force", severity=2, mitre="T1110", mitre_name="Brute Force",
         description="3+ failed sudo/login attempts for one user within 5 minutes."),
    dict(id="privilege_change", name="Privilege change", severity=3, mitre="T1136", mitre_name="Create Account",
         description="New user account created, or sudo used by a user never seen using sudo before."),
    dict(id="port_scan", name="Port scan", severity=2, mitre="T1046", mitre_name="Network Service Discovery",
         description="One source probed 10+ distinct ports within 60 seconds."),
    dict(id="blocklisted_ip", name="Blocklisted IP", severity=3, mitre="T1071", mitre_name="Application Layer Protocol",
         description="Traffic with an IP address found on a threat-intel blocklist."),
    dict(id="blocklisted_domain", name="Blocklisted domain", severity=3, mitre="T1071", mitre_name="Application Layer Protocol",
         description="DNS lookup / connection involving a domain found on a threat-intel blocklist."),
    dict(id="new_listener", name="New listening port", severity=3, mitre="TA0011", mitre_name="Command and Control (tactic)",
         description="A process started listening on a network-reachable (non-loopback) address on a port outside the baseline (possible backdoor / bind shell)."),
    dict(id="suspicious_port_outbound", name="Suspicious outbound port", severity=3, mitre="T1571", mitre_name="Non-Standard Port",
         description="Outbound connection to a port commonly used by reverse shells, IRC C2, telnet, ADB or Tor."),
    dict(id="beaconing", name="C2 beaconing", severity=2, mitre="T1071", mitre_name="Application Layer Protocol",
         description="A process repeatedly connects to the same remote IP at regular intervals (low jitter)."),
    dict(id="dga_like_domain", name="DGA-like domain", severity=1, mitre="T1568", mitre_name="Dynamic Resolution",
         description="Random-looking high-entropy domain names, or a burst of NXDOMAIN responses."),
    dict(id="phishing_domain", name="Phishing domain", severity=2, mitre="T1566", mitre_name="Phishing",
         description="Offline phishing heuristics rate a looked-up/scanned domain suspicious or malicious."),
    dict(id="unusual_process_network", name="Unusual process network activity", severity=3, mitre="TA0002",
         mitre_name="Execution (tactic)",
         description="A process running from /tmp, /dev/shm, /var/tmp, a deleted executable, or a system-daemon name "
                     "running from a non-system path is using the network."),
    dict(id="phishing_analysis", name="Phishing analysis", severity=1, mitre="T1566", mitre_name="Phishing",
         description="Analyst lookup or mailbox scan rated a URL / domain / e-mail malicious. Manual lookups are low "
                     "severity unless this host already resolved or connected to the indicator; mailbox hits are high."),
    dict(id="dns_tunnel", name="DNS tunnelling", severity=2, mitre="T1071.004", mitre_name="Application Layer Protocol: DNS",
         description="Many unique long/random subdomains of one parent domain, or very long random query names."),
    dict(id="persistence", name="Persistence change", severity=2, mitre="TA0003", mitre_name="Persistence (tactic)",
         description="A cron job, systemd unit, autostart entry, shell startup file, SSH authorized key or library "
                     "preload was added or changed (collectors.persistence). Severity by location; raised one level "
                     "when the content references temp dirs, downloads or shells; info only for dpkg upgrades."),
])
RULES["bandwidth_spike"] = dict(
    id="bandwidth_spike", name="Bandwidth spike", severity=2, mitre="TA0010", mitre_name="Exfiltration (tactic)",
    description="Upload or download over one minute far above this host's recent normal level (detectors/bandwidth.py). "
                "Upload is medium, download is low.")
for _r in RULES.values(): _r["enabled"] = True

# ---------------------------------------------------------------- tunables
SSH_FAIL_N, SSH_WIN = 5, 300
SSH_NET_N, SSH_NET_MIN_IPS = 10, 2               # per /24 (v4) or /64 (v6) prefix, same 5 min window
SSH_USER_N, SSH_USER_WIN, SSH_USER_MIN_SRC = 20, 600, 3
TUNNEL_UNIQUE_N, TUNNEL_WIN, TUNNEL_MIN_LABEL = 40, 300, 20
LOCAL_FAIL_N, LOCAL_WIN = 3, 300
SCAN_PORTS_N, SCAN_WIN = 10, 60
# min interval well above the connections collector's 3 s poll so poll quantisation can't fake regularity
BEACON_MIN, BEACON_JITTER, BEACON_MIN_INTERVAL, BEACON_REALERT = 8, 0.20, 20.0, 6 * 3600
NX_N, NX_WIN = 20, 120
PHISH_TTL = 3600
SUSPICIOUS_PORTS = {4444: "Metasploit default", 4445: "Metasploit alt", 1337: "leet / backdoor", 31337: "Back Orifice / elite",
                    6667: "IRC (C2)", 6666: "IRC (C2)", 6697: "IRC TLS (C2)", 23: "Telnet", 2323: "Telnet alt",
                    5555: "Android ADB", 9001: "Tor ORPort", 9030: "Tor DirPort", 9050: "Tor SOCKS", 9150: "Tor Browser SOCKS",
                    1080: "SOCKS proxy", 3389: "RDP", 5900: "VNC", 12345: "NetBus", 20000: "DNP3 / backdoor",
                    8888: "common reverse shell", 50050: "Cobalt Strike teamserver"}
SUSPICIOUS_EXE_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/")
MAX_KEYS = 5000
# blocklists that are high-confidence (C2 / hijacked netblocks / malware & phishing hosts) vs. noisy reputation lists
HIGH_CONF_FEEDS = {"feodo", "spamhaus_drop", "spamhaus_dropv6", "firehol_level1", "urlhaus", "openphish", "certpl_phish"}
VPN_PROCS = {"nordvpnd", "nordvpn", "openvpn", "wireguard", "wg-quick", "tailscaled", "protonvpn", "mullvad-daemon"}
# Networks operated by the providers themselves (not customer-hosted cloud): periodic traffic here is updates/push/
# API keep-alives (Chrome GCM, Claude CLI, GitHub). Beaconing to them is reported at low severity only.
_KNOWN_SERVICE_NETS = [ipaddress.ip_network(n) for n in (
    # Google first-party (not GCP customer ranges)
    "64.233.160.0/19", "66.102.0.0/20", "66.249.64.0/19", "72.14.192.0/18", "74.125.0.0/16", "108.177.0.0/17",
    "142.250.0.0/15", "172.217.0.0/16", "173.194.0.0/16", "209.85.128.0/17", "216.58.192.0/19", "216.239.32.0/19",
    "2607:f8b0::/32", "2a00:1450::/32", "2404:6800::/32", "2800:3f0::/32", "2c0f:fb50::/32",
    # Anthropic
    "160.79.104.0/21", "2607:6bc0::/48",
    # GitHub
    "140.82.112.0/20", "192.30.252.0/22", "185.199.108.0/22",
)]


def _known_service(ip):
    i = _ip(ip)
    return i is not None and any(i.version == n.version and i in n for n in _KNOWN_SERVICE_NETS)

# ---------------------------------------------------------------- state
_lock = threading.RLock()
_q = queue.Queue(maxsize=20000)
_hq = queue.Queue(maxsize=2000)
_engine = Counter()
_hits = Counter()
_started = False


class LRU(OrderedDict):
    def __init__(self, cap=MAX_KEYS, factory=None):
        super().__init__(); self.cap = cap; self.factory = factory

    def get_or(self, key):
        if key in self:
            self.move_to_end(key); return self[key]
        v = self.factory(); self[key] = v
        while len(self) > self.cap: self.popitem(last=False)
        return v

    def put(self, key, v):
        self[key] = v; self.move_to_end(key)
        while len(self) > self.cap: self.popitem(last=False)


_ssh_fail = LRU(factory=lambda: deque(maxlen=200))
_ssh_net = LRU(factory=lambda: deque(maxlen=400))
_ssh_user = LRU(cap=2000, factory=lambda: deque(maxlen=500))
_tunnel = LRU(cap=2000, factory=lambda: deque(maxlen=400))
_bf_ips = LRU()                                   # ip -> ts of bruteforce alert
_local_fail = LRU(factory=lambda: deque(maxlen=200))
_syn = LRU(factory=lambda: deque(maxlen=500))
_conn_in = LRU(factory=lambda: deque(maxlen=500))
_beacon = LRU(factory=lambda: deque(maxlen=30))
_beacon_alerted = LRU()
_nx = LRU(cap=500, factory=lambda: deque(maxlen=200))
_dns_seen = LRU(cap=20000)
_phish_cache = LRU(cap=5000)                      # domain -> (ts, verdict, result|None)
_phish_pending = set()
_sudo_users = set()
_listen_baseline = set()


def _now(ev):
    try: return float(ev.get("ts") or time.time())
    except (TypeError, ValueError): return time.time()


def _data(ev):
    d = ev.get("data")
    return d if isinstance(d, dict) else {}


def _prune(dq, t, win):
    while dq and dq[0][0] < t - win: dq.popleft()


def _alert(rule_id, title, entity="", description="", event_ids=None, evidence=None, severity=None,
           dedup_window=3600, mitre=None, mitre_name=None):
    r = RULES[rule_id]
    if not r["enabled"]: return None
    _hits[rule_id] += 1
    data = {"mitre": mitre or r["mitre"], "mitre_name": mitre_name or r["mitre_name"], "rule_name": r["name"],
            "evidence": evidence or {}}
    try:
        return db.raise_alert(rule_id, r["severity"] if severity is None else severity, title, entity=entity or "",
                              description=description, event_ids=[i for i in (event_ids or []) if i is not None][-200:],
                              data=data, dedup_window=dedup_window)
    except Exception:
        log.exception("raise_alert %s", rule_id); _engine["alert_errors"] += 1


def _ip(s):
    try: return ipaddress.ip_address(str(s).split("%")[0]) if s else None
    except ValueError: return None


def _remote_ip(ev):
    d = ev.get("direction")
    if d == "in" or ev.get("kind") == "syn_in": return ev.get("src_ip")
    if d == "out": return ev.get("dst_ip")
    for k in ("dst_ip", "src_ip"):
        i = _ip(ev.get(k))
        if i is not None and not (i.is_private or i.is_loopback): return ev.get(k)
    return ev.get("dst_ip") or ev.get("src_ip")


# ---------------------------------------------------------------- rules
def _prefix(ip):
    """/24 for IPv4, /64 for IPv6 (the block an attacker typically controls); None if not an IP."""
    i = _ip(ip)
    if i is None: return None
    return str(ipaddress.ip_network(f"{i}/{24 if i.version == 4 else 64}", strict=False))


def _counted(dq):
    return [x for x in dq if x[-1]]


def _r_ssh(ev, kind, t):
    ip = ev.get("src_ip")
    if not ip: return
    if kind == "ssh_failed":
        counted = not _data(ev).get("dup")      # secondary PAM line of the same attempt: evidence only
        user = ev.get("user")
        dq = _ssh_fail.get_or(ip); dq.append((t, ev.get("id"), user, counted)); _prune(dq, t, SSH_WIN)
        att = _counted(dq)
        if len(att) >= SSH_FAIL_N:
            users = Counter(u for _, _, u, _ in att if u)
            _alert("ssh_bruteforce", f"SSH brute force from {ip}", ip,
                   f"{len(att)} failed SSH logins from {ip} in {int(t - att[0][0])}s targeting "
                   f"{', '.join(users) or 'unknown users'}.",
                   [x[1] for x in dq], {"attempts": len(att), "log_lines": len(dq), "window_s": SSH_WIN,
                                         "users": dict(users), "first": att[0][0], "last": t})
            _bf_ips.put(ip, t); dq.clear()
        if not counted: return
        pfx = _prefix(ip)
        i = _ip(ip)
        if pfx and i is not None and not i.is_loopback:
            nq = _ssh_net.get_or(pfx); nq.append((t, ev.get("id"), ip, user, True)); _prune(nq, t, SSH_WIN)
            ips = {x[2] for x in nq}
            if len(nq) >= SSH_NET_N and len(ips) >= SSH_NET_MIN_IPS:
                _alert("ssh_bruteforce", f"SSH brute force from network {pfx} ({len(ips)} addresses)", pfx,
                       f"{len(nq)} failed SSH logins from {len(ips)} different addresses in {pfx} within "
                       f"{int(t - nq[0][0]) or 1}s - an attacker rotating source addresses inside one block.",
                       [x[1] for x in nq][-50:], {"attempts": len(nq), "addresses": sorted(ips)[:50], "prefix": pfx,
                                                  "window_s": SSH_WIN, "method": "prefix"})
                _bf_ips.put(pfx, t); nq.clear()
        if user:
            uq = _ssh_user.get_or(user); uq.append((t, ev.get("id"), ip, True)); _prune(uq, t, SSH_USER_WIN)
            srcs = {_prefix(x[2]) or x[2] for x in uq}
            if len(uq) >= SSH_USER_N and len(srcs) >= SSH_USER_MIN_SRC:
                _alert("ssh_bruteforce", f"Distributed SSH brute force against user {user}", f"user:{user}",
                       f"{len(uq)} failed SSH logins for '{user}' from {len(srcs)} different networks within "
                       f"{int(t - uq[0][0]) or 1}s.", [x[1] for x in uq][-50:],
                       {"attempts": len(uq), "sources": sorted({x[2] for x in uq})[:50], "user": user,
                        "window_s": SSH_USER_WIN, "method": "distributed"})
                for x in uq: _bf_ips.put(x[2], t)
                uq.clear()
    elif kind == "ssh_success":
        key = ip if _bf_ips.get(ip) is not None else _prefix(ip)
        bt = _bf_ips.get(key) if key else None
        if bt is not None and t - bt <= 3600:
            _alert("ssh_bruteforce", f"SSH brute force SUCCEEDED from {ip} (user {ev.get('user') or '?'})", ip,
                   f"Successful SSH login as '{ev.get('user')}' from {ip} after a brute-force burst "
                   f"{int(t - bt)}s earlier. Treat the account as compromised: check the session, rotate credentials.",
                   [ev.get("id")], {"user": ev.get("user"), "bruteforce_ts": bt, "success_ts": t},
                   severity=4, dedup_window=-1, mitre="T1078", mitre_name="Valid Accounts")
            _bf_ips.pop(key, None)         # one escalation per brute-force burst


def _r_local(ev, kind, t):
    who = ev.get("user") or ev.get("src_ip")
    if not who: return
    counted = not _data(ev).get("dup")
    dq = _local_fail.get_or(who); dq.append((t, ev.get("id"), kind, counted)); _prune(dq, t, LOCAL_WIN)
    att = _counted(dq)
    if len(att) >= LOCAL_FAIL_N:
        kinds = Counter(x[2] for x in att)
        _alert("local_auth_bruteforce", f"Repeated authentication failures for {who}", who,
               f"{len(att)} failed local authentication attempts ({', '.join(f'{k}×{n}' for k, n in kinds.items())}) "
               f"for '{who}' within {int(t - att[0][0])}s.",
               [x[1] for x in dq], {"attempts": len(att), "log_lines": len(dq), "kinds": dict(kinds),
                                     "window_s": LOCAL_WIN})
        dq.clear()


def _r_priv(ev, kind, t):
    user = ev.get("user") or _data(ev).get("new_user") or ""
    if kind == "user_added":
        d = _data(ev); action = d.get("action") or "user_added"; group = d.get("group") or ""
        titles = {"user_added": f"New user account created: {user or '?'}",
                  "group_added": f"New group created: {group or '?'}",
                  "group_member_added": f"User {user or '?'} added to group {group or '?'}",
                  "user_deleted": f"User account deleted: {user or '?'}",
                  "group_deleted": f"Group removed: {group or '?'}",
                  "password_changed": f"Password changed for {user or '?'}",
                  "user_modified": f"User account modified: {user or '?'}"}
        mitre = {"user_added": ("T1136", "Create Account"), "group_member_added": ("T1098", "Account Manipulation"),
                 "password_changed": ("T1098", "Account Manipulation"), "user_modified": ("T1098", "Account Manipulation"),
                 "user_deleted": ("T1531", "Account Access Removal")}.get(action, ("T1136", "Create Account"))
        sev = ev.get("severity") if isinstance(ev.get("severity"), int) and ev.get("severity") > 0 else 3
        entity = user or group or action
        _alert("privilege_change", titles.get(action, f"Account change: {action} {entity}"), entity,
               f"{ev.get('summary') or titles.get(action, action)}. Verify this change was intentional "
               f"(service: {d.get('service') or '?'}).",
               [ev.get("id")], {"action": action, "user": user, "group": group, "raw": d.get("raw"),
                                "service": d.get("service")}, severity=min(4, sev), mitre=mitre[0], mitre_name=mitre[1])
    elif kind == "sudo" and user:
        with _lock:
            if user in _sudo_users: return
            _sudo_users.add(user); snapshot = sorted(_sudo_users)
        try: db.kv_set("detect", "sudo_users", snapshot)
        except Exception: pass
        _alert("privilege_change", f"First sudo use by {user}", user,
               f"User '{user}' used sudo for the first time (not in the sudo group baseline). "
               f"Command: {_data(ev).get('command') or _data(ev).get('raw') or '?'}",
               [ev.get("id")], {"user": user, "command": _data(ev).get("command"), "raw": _data(ev).get("raw")},
               severity=2, mitre="T1548", mitre_name="Abuse Elevation Control Mechanism")


def _scan_check(store, key, t, port, eid, label, severity=None):
    if port is None: return
    dq = store.get_or(key); dq.append((t, port, eid)); _prune(dq, t, SCAN_WIN)
    ports = {p for _, p, _ in dq}
    if len(ports) >= SCAN_PORTS_N:
        _alert("port_scan", f"Port scan from {key}", key,
               f"{key} {label} {len(ports)} distinct ports within {int(t - dq[0][0]) or 1}s.",
               [e for _, _, e in dq][-50:],
               {"distinct_ports": len(ports), "ports": sorted(ports, key=lambda x: int(x) if str(x).isdigit() else 0)[:100],
                "packets": len(dq), "window_s": SCAN_WIN, "method": label,
                "known_scanner": severity is not None}, severity=severity)
        dq.clear()


def _r_blocklist(ev, t):
    d = _data(ev); bl = d.get("blocklists")
    if not bl: return
    bl = list(bl) if isinstance(bl, (list, tuple, set)) else [str(bl)]
    dom = (ev.get("domain") or "").lower().rstrip(".")
    rip = _remote_ip(ev)
    dom_bad = bool(dom) and (ev.get("kind") in ("dns_query", "phish_scan") or not rip)
    if dom and not dom_bad:
        try:
            from intel import reputation
            dom_bad = bool(reputation.is_bad_domain(dom))
        except Exception: pass
    where = f"{ev.get('kind')} {ev.get('direction') or ''}".strip()
    proc = ev.get("process")
    if dom_bad:
        _alert("blocklisted_domain", f"Blocklisted domain: {dom}", dom,
               f"{where} involving {dom} (on {', '.join(map(str, bl))})" + (f" by process {proc}" if proc else "") + ".",
               [ev.get("id")], {"blocklists": bl, "kind": ev.get("kind"), "process": proc, "src_ip": ev.get("src_ip")})
    elif rip:
        high = any(str(b) in HIGH_CONF_FEEDS for b in bl)
        outbound = ev.get("kind") == "conn_new" and ev.get("direction") == "out"
        sev = (4 if high else 3) if outbound else (3 if high else 2)
        if not high and botfilter._proc_name(proc) in VPN_PROCS:
            sev = 1            # VPN server IPs often land on noisy reputation lists (shared exit IPs)
        _alert("blocklisted_ip", f"Blocklisted IP: {rip}", rip,
               f"{where} with {rip} (on {', '.join(map(str, bl))})" + (f" by process {proc}" if proc else "") + ".",
               [ev.get("id")], {"blocklists": bl, "kind": ev.get("kind"), "direction": ev.get("direction"),
                                "process": proc, "port": ev.get("dst_port"), "high_confidence": high}, severity=sev)


def _listen_addr(ev):
    d = _data(ev)
    ip = ev.get("src_ip") or d.get("laddr") or d.get("ip") or ev.get("dst_ip")
    port = ev.get("src_port") or d.get("port") or d.get("lport") or ev.get("dst_port")
    if isinstance(ip, str) and ip.count(":") == 1 and not port:      # "0.0.0.0:8080"
        ip, port = ip.rsplit(":", 1)
    proto = (ev.get("proto") or d.get("proto") or "tcp").lower()
    return (str(ip) if ip is not None else ""), port, proto


WILDCARD_ADDRS = ("0.0.0.0", "::", "*", "[::]", "")


def _r_listener(ev, t):
    ip, port, proto = _listen_addr(ev)
    if port in (None, ""): return
    wildcard = ip in WILDCARD_ADDRS
    if not wildcard:
        a = _ip(ip.strip("[]"))
        if a is None or a.is_loopback: return             # only loopback binds are unreachable from the network
    key = f"{proto}/{port}"
    with _lock:
        if key in _listen_baseline: return
        if _data(ev).get("baseline"):            # collector's first snapshot -> learn silently
            _listen_baseline.add(key); learned = True
        else: learned = False
    if learned:
        try: _save_baseline()
        except Exception: pass
        return
    proc = ev.get("process") or "?"
    where = "all interfaces" if wildcard else f"{ip} (exposed to that network)"
    _alert("new_listener", f"New listener {proc} on {ip or '*'}:{port}/{proto}", f"{proto}/{port}",
           f"Process '{proc}' (pid {ev.get('pid')}) is now listening on {where}, port {port}/{proto}. "
           f"If unexpected this could be a backdoor. Accept it via the listener baseline if legitimate.",
           [ev.get("id")], {"process": proc, "pid": ev.get("pid"), "exe": _data(ev).get("exe"), "addr": ip,
                            "port": port, "proto": proto, "scope": "wildcard" if wildcard else "specific"})


def _r_susport(ev, t):
    try: port = int(ev.get("dst_port"))
    except (TypeError, ValueError): return
    if port not in SUSPICIOUS_PORTS: return
    rip = ev.get("dst_ip"); proc = ev.get("process") or "?"
    i = _ip(rip)
    if i is not None and i.is_loopback: return
    _alert("suspicious_port_outbound", f"Outbound to {rip}:{port} ({SUSPICIOUS_PORTS[port]})", rip,
           f"Process '{proc}' connected out to {rip}:{port} — port associated with {SUSPICIOUS_PORTS[port]}.",
           [ev.get("id")], {"process": proc, "pid": ev.get("pid"), "port": port, "label": SUSPICIOUS_PORTS[port],
                            "exe": _data(ev).get("exe")},
           severity=(1 if i is not None and i.is_private else 2) if port in (23, 3389, 5900, 1080, 8888, 5555) else 3)


def _r_beacon(ev, t):
    if _data(ev).get("baseline"): return            # collector start-up snapshot, not a new connection
    rip = ev.get("dst_ip"); i = _ip(rip)
    if not rip or (i is not None and (i.is_loopback or i.is_link_local or i.is_multicast)): return
    proc = ev.get("process") or "?"
    key = (proc, rip)
    dq = _beacon.get_or(key)
    if dq and t <= dq[-1][0]: return               # ignore duplicates / out-of-order
    dq.append((t, ev.get("id"), ev.get("dst_port")))
    if len(dq) < BEACON_MIN: return
    ts = [x[0] for x in dq][-12:]
    iv = [b - a for a, b in zip(ts, ts[1:])]
    mean = statistics.fmean(iv)
    if mean < BEACON_MIN_INTERVAL: return
    jitter = statistics.pstdev(iv) / mean
    if jitter > BEACON_JITTER: return
    last = _beacon_alerted.get(key)
    if last is not None and t - last < BEACON_REALERT: return
    _beacon_alerted.put(key, t)
    known = _known_service(rip)
    _alert("beaconing", f"Beaconing: {proc} → {rip} every ~{mean:.0f}s", rip,
           f"'{proc}' opened {len(ts)} connections to {rip} at a regular ~{mean:.1f}s interval "
           f"(jitter {jitter * 100:.1f}%). Regular call-home behaviour is typical of C2 implants (or update checks).",
           [x[1] for x in dq][-12:], {"process": proc, "interval_s": round(mean, 2), "jitter": round(jitter, 4),
                                       "count": len(ts), "ports": sorted({str(x[2]) for x in dq}),
                                       "known_service_network": known},
           severity=1 if known else None)


def _entropy(s):
    if not s: return 0.0
    c = Counter(s); n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


_TWO_LEVEL_TLDS = {"co.uk", "com.au", "co.jp", "com.br", "co.in", "co.nz", "com.cn", "org.uk", "ac.uk", "gov.uk"}


def dga_score(domain):
    """Return (is_dga_like, info) using offline label statistics."""
    labels = [l for l in domain.lower().rstrip(".").split(".") if l]
    if len(labels) < 2: return False, {}
    body = labels[:-2] if ".".join(labels[-2:]) in _TWO_LEVEL_TLDS and len(labels) >= 3 else labels[:-1]
    best = max(body, key=len)
    if len(best) < 12 or best.startswith("xn--"): return False, {}
    ent = _entropy(best)
    letters = [ch for ch in best if ch.isalpha()]
    vowels = sum(ch in "aeiou" for ch in letters) / max(1, len(letters))
    digits = sum(ch.isdigit() for ch in best) / len(best)
    cons_run = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz]+", best)), default=0)
    score = 0
    if ent >= 3.5: score += 1
    if ent >= 3.9: score += 1
    if vowels < 0.25: score += 1
    if 0.15 <= digits <= 0.7: score += 1
    if cons_run >= 5: score += 1
    if len(best) >= 20: score += 1
    info = {"label": best, "entropy": round(ent, 3), "vowel_ratio": round(vowels, 3), "digit_ratio": round(digits, 3),
            "consonant_run": cons_run, "length": len(best), "score": score}
    return score >= 3 and ent >= 3.3, info


def _is_nx(d):
    rc = d.get("rcode")
    return d.get("nxdomain") is True or str(rc).upper() in ("NXDOMAIN", "3")


_PROVIDER_ID = re.compile(r"d[a-z0-9]{12,14}|(pub-)?[0-9a-f]{16,}")


def _r_dns(ev, t):
    d = _data(ev); dom = (ev.get("domain") or "").lower().rstrip(".")
    if _is_nx(d):
        src = ev.get("src_ip") or "localhost"
        dq = _nx.get_or(src); dq.append((t, ev.get("id"), dom)); _prune(dq, t, NX_WIN)
        if len(dq) >= NX_N:
            doms = list(dict.fromkeys(x[2] for x in dq if x[2]))
            _alert("dga_like_domain", f"NXDOMAIN burst from {src} ({len(dq)} in {NX_WIN // 60} min)", src,
                   f"{len(dq)} failed DNS lookups (NXDOMAIN) from {src} within {int(t - dq[0][0]) or 1}s — "
                   f"typical of DGA malware searching for its C2.", [x[1] for x in dq][-50:],
                   {"count": len(dq), "sample_domains": doms[:25], "window_s": NX_WIN}, severity=2)
            dq.clear()
    if not dom: return
    _r_tunnel(ev, dom, t)
    if dom in _dns_seen: return
    _dns_seen.put(dom, t)
    mt = botfilter.multi_tenant_suffix(dom)
    if mt:
        customer = dom[:-len(mt) - 1]
        bad, info = dga_score(customer + ".mt")
        # provider-assigned random IDs (CloudFront dXXXXXXXXXXXXX, R2 pub-<hex>, hex bucket/object hashes) are random
        # by design: skip those formats and require a stronger score than for a normal registered domain
        if _PROVIDER_ID.fullmatch(info.get("label", "")) or info.get("score", 0) < 4: bad = False
        if info: info["hosting_suffix"] = mt
    else:
        bad, info = dga_score(dom)
    if bad:
        _alert("dga_like_domain", f"DGA-like domain: {dom}", dom,
               f"Domain label '{info['label']}' looks algorithmically generated (entropy {info['entropy']}, "
               f"vowel ratio {info['vowel_ratio']}).", [ev.get("id")], {**info, "domain": dom, "process": ev.get("process")},
               severity=2 if info["score"] >= 5 else 1)
    _phish_queue(dom, ev)


def _parent(dom):
    labels = dom.split(".")
    n = 3 if ".".join(labels[-2:]) in _TWO_LEVEL_TLDS else 2
    mt = botfilter.multi_tenant_suffix(dom)
    if mt: n = mt.count(".") + 2                  # parent = customer name under the hosting platform
    return ".".join(labels[-n:]) if len(labels) > n else ""


def _r_tunnel(ev, dom, t):
    sub_labels = dom.split(".")
    longest = max(sub_labels, key=len)
    if len(dom) > 100 or (len(longest) >= 50 and _entropy(longest) >= 3.8):
        _alert("dns_tunnel", f"Very long DNS query name under {_parent(dom) or dom}", _parent(dom) or dom,
               f"DNS query of {len(dom)} characters (longest label {len(longest)}, entropy {_entropy(longest):.2f}) - "
               f"data encoded in DNS names is typical of DNS tunnelling / exfiltration.", [ev.get("id")],
               {"query": dom[:255], "length": len(dom), "label_length": len(longest),
                "entropy": round(_entropy(longest), 3), "qtype": _data(ev).get("qtype"), "process": ev.get("process")},
               severity=1)
    parent = _parent(dom)
    if not parent: return
    sub = dom[:-len(parent) - 1]
    if len(sub) < TUNNEL_MIN_LABEL: return
    dq = _tunnel.get_or(parent)
    if any(x[2] == sub for x in dq): return
    dq.append((t, ev.get("id"), sub)); _prune(dq, t, TUNNEL_WIN)
    if len(dq) >= TUNNEL_UNIQUE_N:
        ent = statistics.fmean(_entropy(x[2]) for x in dq)
        if ent >= 3.5:
            _alert("dns_tunnel", f"DNS tunnelling suspected via {parent}", parent,
                   f"{len(dq)} unique long subdomains of {parent} within {int(t - dq[0][0]) or 1}s "
                   f"(mean entropy {ent:.2f}).", [x[1] for x in dq][-50:],
                   {"unique_subdomains": len(dq), "mean_entropy": round(ent, 3), "sample": [x[2] for x in dq][:10],
                    "window_s": TUNNEL_WIN, "process": ev.get("process")})
        dq.clear()


# ---- phishing (heavy, off-thread)
def _phish_queue(dom, ev, verdict=None, result=None):
    if not RULES["phishing_domain"]["enabled"]: return
    now = time.time()
    with _lock:
        c = _phish_cache.get(dom)
        if c and now - c[0] < PHISH_TTL:
            if c[1] in ("malicious", "suspicious"): _phish_alert(dom, c[1], c[2], ev)
            return
        if verdict:
            _phish_cache.put(dom, (now, verdict, result))
        elif dom in _phish_pending or len(_phish_pending) > 1000:
            return
    if verdict:
        if verdict in ("malicious", "suspicious"): _phish_alert(dom, verdict, result, ev)
        return
    try:
        _hq.put_nowait((dom, {"id": ev.get("id"), "kind": ev.get("kind"), "process": ev.get("process"),
                              "src_ip": ev.get("src_ip")}))
        with _lock: _phish_pending.add(dom)
    except queue.Full:
        _engine["heavy_dropped"] += 1


_analyze = None


def _get_analyzer():
    global _analyze
    if _analyze is None:
        from phishing import analyzer
        fn = analyzer.analyze_domain
        try: params = inspect.signature(fn).parameters
        except (TypeError, ValueError): params = {}
        kw = {}
        if "offline" in params: kw["offline"] = True
        if "online" in params: kw["online"] = False
        if "whois" in params: kw["whois"] = False
        if "network" in params: kw["network"] = False
        _analyze = lambda d: fn(d, **kw)
    return _analyze


def _phish_alert(dom, verdict, result, ev):
    result = result or {}
    findings = result.get("findings") or []
    top = "; ".join(f.get("title", "") for f in findings[:3] if isinstance(f, dict))
    _alert("phishing_domain", f"{'Malicious' if verdict == 'malicious' else 'Suspicious'} domain: {dom}", dom,
           f"Phishing heuristics rated {dom} {verdict} (score {result.get('score', '?')}). {top}".strip(),
           [ev.get("id")], {"verdict": verdict, "score": result.get("score"), "findings": findings[:10],
                            "kind": ev.get("kind"), "process": ev.get("process")},
           severity=3 if verdict == "malicious" else 2)


def _heavy_worker():
    while True:
        try:
            dom, ev = _hq.get()
        except Exception:
            time.sleep(1); continue
        try:
            res = None
            try:
                res = _get_analyzer()(dom)
            except Exception as e:
                _engine["phish_errors"] += 1; log.debug("analyze_domain(%s) failed: %s", dom, e)
            verdict = (res or {}).get("verdict") or "unknown"
            with _lock:
                _phish_cache.put(dom, (time.time(), verdict, res)); _phish_pending.discard(dom)
            if verdict in ("malicious", "suspicious"): _phish_alert(dom, verdict, res, ev)
            _engine["phish_checked"] += 1
        except Exception:
            log.exception("heavy worker")
        finally:
            _hq.task_done()


def _r_phish_scan(ev, t):
    d = _data(ev)
    # The analyzer (source phish/mailbox) already stored a verdict and raised "phishing_analysis" for malicious
    # results; re-alerting here would duplicate it (and for e-mails the event domain is not the bad domain).
    if ev.get("source") in ("phish", "mailbox") and d.get("verdict"):
        return
    dom = (ev.get("domain") or d.get("domain") or "").lower().rstrip(".")
    if not dom:
        url = d.get("url") or ""
        m = re.match(r"^[a-z][a-z0-9+.-]*://([^/:?#@]+@)?([^/:?#]+)", str(url), re.I)
        dom = m.group(2).lower() if m else ""
    if not dom: return
    v = d.get("verdict")
    _phish_queue(dom, ev, verdict=v, result=d if v else None)


def _r_unusual_proc(ev, t):
    d = _data(ev); exe = str(d.get("exe") or "")
    if not exe: return
    if botfilter.exe_upgraded(d):
        # package upgrade replaced the binary with a trusted root-owned file: restart pending, not an implant
        _engine["upgraded_exe"] += 1
        return
    deleted = exe.endswith("(deleted)") or bool(d.get("exe_deleted"))
    pname = botfilter._proc_name(ev.get("process"))
    masq = pname in botfilter.BACKGROUND_PROCS and not deleted and not botfilter.trusted_exe(exe)
    tmp = exe.startswith(SUSPICIOUS_EXE_PREFIXES)
    if not (deleted or tmp or masq): return
    proc = ev.get("process") or exe.rsplit("/", 1)[-1]
    rip = _remote_ip(ev)
    if masq:
        title = f"Process named like system daemon '{proc}' runs from {exe}"
        why = (f"'{proc}' is the name of a system daemon, but this process runs from {exe}, not a root-owned system "
               f"directory - classic masquerading to blend in with background traffic.")
        mitre = ("T1036.005", "Masquerading: Match Legitimate Name or Location")
    elif deleted:
        title, why = "Network activity from deleted binary", "Its executable was deleted after start (common anti-forensics)."
        mitre = ("T1070.004", "Indicator Removal: File Deletion")
    else:
        title, why = f"Network activity from {exe}", "Malware commonly runs from writable temp directories."
        mitre = ("TA0002", "Execution (tactic)")
    _alert("unusual_process_network", title, exe,
           f"Process '{proc}' (pid {ev.get('pid')}) running from {exe} made a {ev.get('kind')} "
           f"{ev.get('direction') or ''} to {rip}:{ev.get('dst_port')}. {why}", [ev.get("id")],
           {"exe": exe, "deleted": deleted, "masquerade": masq, "process": proc, "pid": ev.get("pid"), "remote": rip,
            "port": ev.get("dst_port"), "cmdline": d.get("cmdline")}, mitre=mitre[0], mitre_name=mitre[1])


def _r_bandwidth(ev, t):
    d = _data(ev); up = d.get("flow") != "download"
    word = "Upload" if up else "Download"
    bps, base = float(d.get("bps") or 0), float(d.get("baseline_bps") or 0)
    ratio = f"{bps / base:.0f}x" if base >= 1024 else "far above"
    _alert("bandwidth_spike", f"{word} spike: {bps / 1e6:.1f} MB/s ({ratio} normal)", f"{word.lower()} bandwidth",
           f"{word} averaged {bps / 1e6:.1f} MB/s over {d.get('window_s')}s; the recent normal level is {base / 1e6:.2f} MB/s. "
           + ("Large unexpected uploads can mean data exfiltration. " if up else "")
           + "Check which process is responsible (Network page).", [ev.get("id")],
           {k: d.get(k) for k in ("flow", "bps", "baseline_bps", "window_s")}, severity=2 if up else 1,
           mitre=None if up else "T1105", mitre_name=None if up else "Ingress Tool Transfer")


def src_scanner_candidate(d, why):
    return "scanner" in why or (not why and any(d.get(k) for k in ("rdns", "org", "asn", "tags")))


PERSIST_MAP = {  # category -> (base severity, technique, name)
    "cron": (2, "T1053.003", "Scheduled Task/Job: Cron"),
    "systemd": (2, "T1543.002", "Create or Modify System Process: Systemd Service"),
    "autostart": (2, "T1547.013", "Boot or Logon Autostart Execution: XDG Autostart Entries"),
    "shell": (1, "T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification"),
    "ssh_keys": (3, "T1098.004", "Account Manipulation: SSH Authorized Keys"),
    "preload": (3, "T1574.006", "Hijack Execution Flow: Dynamic Linker Hijacking"),
}


def _r_persist(ev, kind, t):
    d = _data(ev)
    cat = d.get("category")
    if cat not in PERSIST_MAP: return
    sev, tech, tname = PERSIST_MAP[cat]
    path = d.get("path") or ""
    if kind == "persist_preload_env":
        path = d.get("exe") or "?"
    elif path.startswith("/etc/ld.so.conf.d"):
        sev = 2                                   # library search path, not a forced preload
    sus = [str(x) for x in (d.get("suspicious") or [])][:10]
    if sus: sev += 1
    if kind == "persist_removed": return          # event is stored (visible in Events); removal installs nothing
    forced_preload = cat == "preload" and not path.startswith("/etc/ld.so.conf.d")
    if d.get("package_update") and not forced_preload:
        sev = 0                                   # info alert: dpkg replaced a packaged file during an upgrade
    sev = max(0, min(4, sev))
    verb = {"persist_added": "added", "persist_modified": "modified", "persist_removed": "removed",
            "persist_dir_changed": "changed (directory not readable)", "persist_preload_env": "preload in environment"}[kind]
    if kind == "persist_preload_env":
        title = f"{d.get('var')} set for {ev.get('process') or '?'}"
        desc = (f"Process '{ev.get('process')}' (pid {ev.get('pid')}, {path}) runs with {d.get('var')}={d.get('value')}. "
                f"Preloaded libraries run inside every program started from that environment.")
    else:
        title = f"Persistence {verb}: {path}"
        desc = (f"{cat} location {path} was {verb}"
                + (f" (owner {d.get('owner')})" if d.get("owner") else "") + ". "
                + ("dpkg updated this packaged file during an upgrade. " if d.get("package_update") else "")
                + (f"Suspicious content: {', '.join(sus)}. " if sus else "")
                + "Check that you or a package made this change.")
    _alert("persistence", title, path, desc, [ev.get("id")],
           {"category": cat, "change": kind, "path": path, "owner": d.get("owner"), "sha256": d.get("sha256"),
            "snippet": d.get("snippet"), "suspicious": sus, "package_update": bool(d.get("package_update")),
            "link_target": d.get("link_target"), "var": d.get("var"), "value": d.get("value")},
           severity=sev, dedup_window=0, mitre=tech, mitre_name=tname)


# ---------------------------------------------------------------- dispatcher
def process(ev):
    """Evaluate all rules for one event synchronously."""
    kind = ev.get("kind") or ""
    if ev.get("source") == "detector": return
    t = _now(ev)
    noise = bool(ev.get("is_noise"))
    with _lock:
        _engine["processed"] += 1
        if _data(ev).get("blocklists"): _r_blocklist(ev, t)
        if kind in ("conn_new", "conn_listen", "conn_closed") and _data(ev).get("exe"): _r_unusual_proc(ev, t)
        if noise and kind != "phish_scan":
            # Noise must never fully suppress detection of attacker-controllable traits.
            d = _data(ev); why = str(d.get("noise_reason") or "")
            if kind == "syn_in" and src_scanner_candidate(d, why):
                # only a verified research scanner (ASN org / forward-confirmed exact rDNS) is downgraded
                _scan_check(_syn, ev.get("src_ip"), t, ev.get("dst_port"), ev.get("id"), "sent SYNs to",
                            severity=1 if botfilter.known_scanner(d) else None)
            elif kind == "conn_new" and ev.get("direction") == "out" and not why.startswith("allowlist"):
                _r_susport(ev, t)
            elif kind == "dns_query" and botfilter.is_multi_tenant(ev.get("domain")):
                _r_dns(ev, t)
            return
        if kind in ("ssh_failed", "ssh_success"): _r_ssh(ev, kind, t)
        elif kind in ("sudo_failed", "login_failed"): _r_local(ev, kind, t)
        elif kind in ("user_added", "sudo"): _r_priv(ev, kind, t)
        elif kind == "syn_in":
            _scan_check(_syn, ev.get("src_ip"), t, ev.get("dst_port"), ev.get("id"), "sent SYNs to")
        elif kind == "conn_new":
            if ev.get("direction") == "in" and ev.get("src_ip"):
                _scan_check(_conn_in, ev.get("src_ip"), t, ev.get("dst_port"), ev.get("id"), "connected to")
            elif ev.get("direction") == "out":
                _r_susport(ev, t); _r_beacon(ev, t)
        elif kind == "conn_listen": _r_listener(ev, t)
        elif kind == "dns_query": _r_dns(ev, t)
        elif kind == "phish_scan": _r_phish_scan(ev, t)
        elif kind == "bandwidth_spike": _r_bandwidth(ev, t)
        elif kind.startswith("persist_"): _r_persist(ev, kind, t)


def _on_event(ev):
    if not isinstance(ev, dict) or ev.get("source") == "detector": return
    try: _q.put_nowait(ev)
    except queue.Full: _engine["dropped"] += 1


def _worker():
    last_hb = 0
    while True:
        try:
            ev = _q.get(timeout=5)
        except queue.Empty:
            ev = None
        except Exception:
            time.sleep(1); continue
        if ev is not None:
            try: process(ev)
            except Exception: log.exception("rule processing failed"); _engine["errors"] += 1
            finally: _q.task_done()
        if time.time() - last_hb > 10:
            last_hb = time.time()
            registry.health.set(NAME, True, _status_detail())


def flush(timeout=10):
    """Wait until queued events (and heavy checks) are processed. For tests."""
    end = time.time() + timeout
    while time.time() < end:
        if _q.unfinished_tasks == 0 and _hq.unfinished_tasks == 0: return True
        time.sleep(0.02)
    return False


# ---------------------------------------------------------------- persistence / baselines
def _load_state():
    try:
        en = db.kv_get("detect", "rules_enabled") or {}
        for rid, v in en.items():
            if rid in RULES: RULES[rid]["enabled"] = bool(v)
    except Exception: log.exception("load enabled flags")
    users = set()
    try: users |= set(db.kv_get("detect", "sudo_users") or [])
    except Exception: pass
    users.add("root")
    for g in ("sudo", "admin", "wheel") if grp and not config.DEMO else ():
        try: users |= set(grp.getgrnam(g).gr_mem)
        except KeyError: pass
    with _lock: _sudo_users.clear(); _sudo_users.update(users)
    base = None
    try: base = db.kv_get("detect", "listen_baseline")
    except Exception: pass
    migrated = False
    try: migrated = bool(db.kv_get("detect", "listen_baseline_v2"))
    except Exception: pass
    if config.DEMO: base = []                      # the demo has no real listeners to learn
    elif base is None or not migrated:
        exposed, loop_only = _current_listeners(with_loopback=True)
        if base is None: base = sorted(exposed)
        else:   # v1 seeded loopback-only ports too: a later 0.0.0.0 bind on such a port would be silently accepted
            base = sorted((set(base) - loop_only) | exposed)
        try: db.kv_set("detect", "listen_baseline", base); db.kv_set("detect", "listen_baseline_v2", True)
        except Exception: pass
    with _lock: _listen_baseline.clear(); _listen_baseline.update(base)


def _current_listeners(with_loopback=False):
    """Network-reachable listeners as {"tcp/22", ...}; with_loopback -> (exposed, loopback_only)."""
    exposed, loop = set(), set()
    try:
        import psutil
        for c in psutil.net_connections(kind="inet"):
            if not c.laddr: continue
            if c.status == psutil.CONN_LISTEN: k = f"tcp/{c.laddr.port}"
            elif c.type == 2 and not c.raddr: k = f"udp/{c.laddr.port}"      # SOCK_DGRAM bound
            else: continue
            a = _ip(c.laddr.ip)
            (loop if a is not None and a.is_loopback else exposed).add(k)
    except Exception:
        log.debug("psutil listeners failed", exc_info=True)
    return (exposed, loop - exposed) if with_loopback else exposed


def _save_baseline():
    with _lock: b = sorted(_listen_baseline)
    db.kv_set("detect", "listen_baseline", b); return b


def _status_detail():
    return (f"{sum(1 for r in RULES.values() if r['enabled'])}/{len(RULES)} rules enabled; "
            f"{_engine['processed']} events evaluated, {sum(_hits.values())} rule hits, "
            f"queue {_q.qsize()}, dropped {_engine['dropped']}")


def start():
    global _started
    if _started: return
    _started = True
    _load_state()
    bus.subscribe(_on_event)
    threading.Thread(target=_worker, name="detect-rules", daemon=True).start()
    threading.Thread(target=_heavy_worker, name="detect-heavy", daemon=True).start()
    registry.health.set(NAME, True, "started")


def status():
    return {"ok": _started, "detail": _status_detail() if _started else "not started"}


# ---------------------------------------------------------------- HTTP
bp = Blueprint("detect", __name__)


def _rule_rows():
    c = db.conn()
    tot = {r[0]: (r[1], r[2]) for r in c.execute("SELECT rule, COUNT(*), MAX(updated) FROM alerts GROUP BY rule")}
    op = {r[0]: r[1] for r in c.execute(
        "SELECT rule, COUNT(*) FROM alerts WHERE status IN('open','investigating') GROUP BY rule")}
    out = []
    for rid, r in RULES.items():
        out.append({**r, "hits": _hits.get(rid, 0), "alerts": tot.get(rid, (0, None))[0],
                    "open": op.get(rid, 0), "last": tot.get(rid, (0, None))[1]})
    return out


@bp.get("/rules")
def api_rules():
    return jsonify(_rule_rows())


@bp.post("/rules/<rid>")
def api_rule_set(rid):
    if rid not in RULES: return jsonify(error="unknown rule"), 404
    j = request.get_json(force=True, silent=True) or {}
    if "enabled" in j:
        RULES[rid]["enabled"] = bool(j["enabled"])
        db.kv_set("detect", "rules_enabled", {k: v["enabled"] for k, v in RULES.items()})
    return jsonify(next(r for r in _rule_rows() if r["id"] == rid))


@bp.get("/stats")
def api_stats():
    try: since = float(request.args.get("since") or (time.time() - 86400))
    except ValueError: since = time.time() - 86400
    c = db.conn()
    by_rule = {r[0]: r[1] for r in c.execute("SELECT rule, COUNT(*) FROM alerts WHERE ts>=? GROUP BY rule", (since,))}
    by_sev = {str(r[0]): r[1] for r in c.execute("SELECT severity, COUNT(*) FROM alerts WHERE ts>=? GROUP BY severity", (since,))}
    by_status = {r[0]: r[1] for r in c.execute("SELECT status, COUNT(*) FROM alerts WHERE ts>=? GROUP BY status", (since,))}
    tl = OrderedDict()
    for h, sev, n in c.execute("SELECT CAST(ts/3600 AS INTEGER)*3600 AS h, severity, COUNT(*) FROM alerts WHERE ts>=? "
                               "GROUP BY h, severity ORDER BY h", (since,)):
        e = tl.setdefault(h, {"ts": h, "count": 0, "by_severity": {}})
        e["count"] += n; e["by_severity"][str(sev)] = n
    return jsonify(since=since, total=sum(by_rule.values()), by_rule=by_rule, by_severity=by_sev, by_status=by_status,
                   timeline=list(tl.values()),
                   engine={"processed": _engine["processed"], "dropped": _engine["dropped"], "queue": _q.qsize(),
                           "heavy_queue": _hq.qsize(), "phish_checked": _engine["phish_checked"],
                           "hits": dict(_hits)})


def _patterns_from(j):
    p = j.get("patterns") if isinstance(j.get("patterns"), list) else [j.get("pattern") or request.args.get("pattern")]
    return [str(x).strip() for x in p if x and str(x).strip()]


@bp.get("/allowlist")
def api_allow_get():
    return jsonify(patterns=botfilter.get_allowlist())


@bp.post("/allowlist")
def api_allow_add():
    j = request.get_json(force=True, silent=True) or {}
    pats = _patterns_from(j)
    if not pats: return jsonify(error="pattern required"), 400
    try:
        for p in pats: botfilter.validate_allow(p)
        matched = 0
        for p in pats:
            try: matched += botfilter.count_matches(p)
            except Exception: pass
        if j.get("dry_run"):
            return jsonify(pattern=pats[0] if len(pats) == 1 else pats, matched_24h=matched)
        for p in pats: botfilter.add_allow(p)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    return jsonify(patterns=botfilter.get_allowlist(), matched_24h=matched)


@bp.delete("/allowlist")
def api_allow_del():
    pats = _patterns_from(request.get_json(force=True, silent=True) or {})
    if not pats: return jsonify(error="pattern required"), 400
    for p in pats: botfilter.remove_allow(p)
    return jsonify(patterns=botfilter.get_allowlist())


@bp.get("/noise")
def api_noise():
    return jsonify(botfilter.stats())


def _lkey(j):
    port = j.get("port") or request.args.get("port")
    proto = str(j.get("proto") or request.args.get("proto") or "tcp").lower()
    try: port = int(port)
    except (TypeError, ValueError): return None
    return f"{proto}/{port}"


@bp.get("/baseline/listeners")
def api_base_get():
    with _lock: return jsonify(ports=sorted(_listen_baseline))


@bp.post("/baseline/listeners")
def api_base_add():
    k = _lkey(request.get_json(force=True, silent=True) or {})
    if not k: return jsonify(error="port required"), 400
    with _lock: _listen_baseline.add(k)
    return jsonify(ports=_save_baseline())


@bp.delete("/baseline/listeners")
def api_base_del():
    k = _lkey(request.get_json(force=True, silent=True) or {})
    if not k: return jsonify(error="port required"), 400
    with _lock: _listen_baseline.discard(k)
    return jsonify(ports=_save_baseline())
