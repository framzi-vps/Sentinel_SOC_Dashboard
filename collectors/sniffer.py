"""Packet / DNS sniffer (worker W2).

Captures, with a kernel BPF filter (store=False, nothing is written to disk):
  * DNS (udp/tcp port 53) on every UP interface (lo, wlo1, nordlynx/tun VPN interfaces...) -> `dns_query` events
  * inbound TCP SYN (no ACK) to one of our local addresses from a non-local source -> `syn_in` events
  * metric `net.pps` every 5s (packets/s matched by the filter, labels {mode})

Promiscuous mode is OFF (conf.sniff_promisc=False, promisc=False): only frames addressed to this host are seen.
Raw capture needs CAP_NET_RAW. Without it the module runs in mode='unprivileged' (no events, health not ok,
detail "no capture privilege — run ./setup_capture.sh"). If scapy/libpcap is missing: mode='unavailable'.
The app never crashes because of this module.

EVENTS
  dns_query  source='dns'  domain (lowercase, no trailing dot), src_ip (query source), dst_ip (resolver),
             dst_port 53, proto 'udp', direction 'out' (local source) | 'in', severity 2 if blocklisted else 0,
             is_noise via detectors.botfilter.classify, summary "A example.com -> 1.2.3.4",
             data {qtype, iface, answers:[{type,value}], rcode:'NOERROR'|'NXDOMAIN'|...|None (timeout),
                   count (occurrences in the 60s dedupe window, updated in place), blocklists, noise_reason}
             Dedupe: same domain from the same host (this host counts as one) within 60s -> count++, no new row.
  syn_in     source='sniffer'  src_ip, src_port, dst_ip, dst_port, proto 'tcp', direction 'in',
             severity 2 if intel.reputation.is_bad_ip(src) else 0,
             data {iface, count, blocklists, country, tags[], rdns?, org?, asn?, enriched?};
             deduped per (src_ip, dst_port) per 30s (count updated in place).
             Enrichment: country/tor tag are added inline (offline, fast). rDNS (+ASN/org only if online_lookups)
             come from intel.reputation.lookup_ip() on a separate background thread, once per new src_ip (cached
             SYN_INTEL_TTL); stored events from that IP are then updated in place and re-classified by the bot
             filter (so internet scanners recognised by rDNS become is_noise=1). Automatic rDNS runs only
             if config key "syn_rdns" is true (default false: then only offline intel is used).

HTTP (blueprint "dns", mounted at /api/dns)
  `since` params accept an epoch, or a value < 1e9 meaning "seconds ago" (same as /api/traffic).
  GET /api/dns/recent?limit=200&q=<substr>&noise=0|1&since=<epoch>
        -> [event, ...] newest first (dns_query events; noise=1 includes bot/background noise)
  GET /api/dns/top?since=<epoch, default now-24h>&limit=25&noise=0|1
        -> [{domain, count, last_ts, blocklists:[...], nx: <NXDOMAIN events>}, ...] sorted by count desc
  GET /api/dns/syn?since=<epoch, default now-1h>&limit=200
        -> [syn_in event, ...] newest first
  GET /api/dns/stats?since=<default now-24h>&noise=0|1
        -> {queries, rows, unique_domains, since}   queries = SUM(data.count): the one "DNS queries" number
  GET /api/dns/status
        -> {mode:'capture'|'unprivileged'|'unavailable'|'starting', iface:[names], pps:float,
            packets:int, dns_events:int, syn_events:int, dot_events:int, deduped:int, forwarded:int,
            rate_limited:int, queue_dropped:int, ignored_transit:int, flood_events:int, detail:str}

COUNTING (systemd-resolved): one application lookup is seen twice — app->127.0.0.53 on lo, then
  resolved->upstream on wlo1/nordlynx. The stub query is counted; an upstream query for the same name within
  STUB_FORWARD_S of a stub query is its forwarded copy (answers merged, not counted; stats.forwarded).
  Direct queries to an external resolver (no stub query) count normally. DNS where neither end is this host is ignored.

RATE LIMITS (anti disk-fill): new rows (not deduped repeats) pass token buckets — this host 300 burst/300 per min,
  each remote /24 (v4) or /64 (v6) 20/min, all sources 600/min — and a rolling 24h ceiling of DAILY_CEILING rows.
  Anything over the limit is counted, and once a minute summarised as one `sniffer_flood` event (source 'sniffer',
  severity 3, data {dropped, by_kind, reasons, top_sources}) plus alert rule 'sniffer_flood' (deduped 1h).

BLIND SPOTS: DNS over TCP/53 is parsed (single-segment messages; data.transport='tcp'). DNS-over-TLS (853) can't be
  read: outbound connections to it become `dns_encrypted` events (source 'sniffer', severity 1, dst_ip/dst_port,
  deduped per resolver per 10 min). DoH (HTTPS/443) is indistinguishable from web traffic and is not detected here.
"""
import importlib, ipaddress, json, logging, queue, threading, time

from flask import Blueprint, jsonify, request

from core import db, registry

log = logging.getLogger("sniffer")
NAME = "collectors.sniffer"
BPF = ("udp port 53 or (tcp port 53 and tcp[tcpflags] & tcp-push != 0)"
       " or (tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0)"
       " or (ip6 and ip6[6] == 6 and ip6[53] & 0x12 == 0x02)")
NO_PRIV = "no capture privilege — run ./setup_capture.sh"
DNS_DEDUPE_S, SYN_DEDUPE_S, DOT_DEDUPE_S = 60, 30, 600
QUERY_TIMEOUT_S, PKT_DUP_S = 3.0, 2.0
STUB_FORWARD_S = 3.0                 # upstream query this soon after a stub query for the same name = forwarded copy
MAX_PENDING, MAX_DEDUPE = 5000, 20000
ENCRYPTED_DNS_PORTS = {853}          # DNS-over-TLS / DoQ
# Rate limits (A1-10): token buckets on NEW stored events (deduped repeats are only counters, never rows).
#   per source: (burst, refill/s). "local" = this host. Remote sources aggregate per /24 (v4) or /64 (v6) so
#   spoofed/rotating addresses share one bucket. Global caps bound total rows/s; a daily ceiling bounds disk.
RL_LOCAL = (300, 5.0)                # this host: 300 burst, 300/min sustained
RL_REMOTE = (20, 20 / 60.0)          # each remote prefix: 20 burst, 20/min
RL_GLOBAL = (600, 10.0)              # all sniffer rows: 600 burst, 600/min
DAILY_CEILING = 100_000              # max sniffer rows per rolling 24h (~40 MB); further events are counted only
FLOOD_REPORT_S = 60                  # at most one sniffer_flood summary event per minute
SYN_INTEL_TTL, MAX_SYN_INTEL, MAX_SYN_WAIT = 6 * 3600, 5000, 2000
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
          64: "SVCB", 65: "HTTPS", 255: "ANY"}

bp = Blueprint("dns", __name__)


def _mod(name):
    try:
        return importlib.import_module(name)
    except Exception:
        return None


class LocalAddrs:
    """Set of this host's IP addresses (psutil.net_if_addrs), refreshed every 30s."""
    def __init__(self):
        self.addrs, self.ifaces, self._ts = set(), [], 0

    def refresh(self, force=False):
        if not force and time.time() - self._ts < 30:
            return
        self._ts = time.time()
        try:
            import psutil
            addrs, ifaces = set(), []
            stats = psutil.net_if_stats()
            for name, lst in psutil.net_if_addrs().items():
                if stats.get(name) is None or stats[name].isup:
                    ifaces.append(name)
                for a in lst:
                    if a.family.name in ("AF_INET", "AF_INET6"):
                        addrs.add(a.address.split("%")[0])
            self.addrs, self.ifaces = addrs, sorted(ifaces)
        except Exception:
            log.exception("local addrs")

    def is_local(self, ip):
        if not ip:
            return False
        if ip in self.addrs:
            return True
        try:
            return ipaddress.ip_address(ip).is_loopback
        except ValueError:
            return False


def parse_packet(pkt):
    """Pure parser. Returns ('dns', dict) | ('syn', dict) | None."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.dns import DNS
    ipl = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if ipl is None:
        return None
    src, dst = ipl.src, ipl.dst
    iface = getattr(pkt, "sniffed_on", None)
    transport = "udp"
    if pkt.haslayer(TCP):
        t = pkt[TCP]
        f = int(t.flags)
        if f & 0x02 and not f & 0x10:
            return "syn", {"src_ip": src, "dst_ip": dst, "src_port": int(t.sport), "dst_port": int(t.dport),
                           "iface": iface}
        if 53 not in (int(t.sport), int(t.dport)) or not pkt.haslayer(DNS):
            return None
        u, transport = t, "tcp"      # DNS over TCP (single-segment messages; scapy strips the length prefix)
    elif not pkt.haslayer(UDP) or not pkt.haslayer(DNS):
        return None
    else:
        u = pkt[UDP]
    d = pkt[DNS]
    if not d.qd:
        return None
    try:
        q = d.qd[0] if hasattr(d.qd, "__getitem__") else d.qd
        qname = q.qname.decode(errors="replace") if isinstance(q.qname, bytes) else str(q.qname)
        qtype = int(q.qtype)
    except Exception:
        return None
    domain = qname.rstrip(".").lower()
    if not domain:
        return None
    out = {"id": int(d.id), "qr": int(d.qr), "domain": domain, "qtype": QTYPES.get(qtype, str(qtype)),
           "src_ip": src, "dst_ip": dst, "src_port": int(u.sport), "dst_port": int(u.dport), "iface": iface,
           "transport": transport}
    if d.qr:
        out["rcode"] = RCODES.get(int(d.rcode), str(int(d.rcode)))
        answers = []
        try:
            rrs = d.an if isinstance(d.an, list) else ([d.an] if d.an is not None else [])
            for rr in list(rrs)[:64]:
                t = int(getattr(rr, "type", 0))
                if t in (1, 28, 5):
                    v = rr.rdata
                    v = v.decode(errors="replace") if isinstance(v, bytes) else str(v)
                    answers.append({"type": QTYPES[t], "value": v.rstrip(".").lower() if t == 5 else v})
        except Exception:
            pass
        out["answers"] = answers[:32]
    return "dns", out


def _is_loopback(ip):
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def src_prefix(ip):
    """Rate-limit key for a remote address: /24 for IPv4, /64 for IPv6 (spoofers rotate within a prefix)."""
    try:
        a = ipaddress.ip_address(ip)
        return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 64}", strict=False))
    except ValueError:
        return str(ip)


class RateLimiter:
    """Token buckets keyed by string. Bounded: at most MAX_DEDUPE keys (idle/full buckets dropped first)."""
    def __init__(self):
        self.b = {}

    def allow(self, key, burst, rate, now):
        tok, ts = self.b.get(key, (float(burst), now))
        tok = min(float(burst), tok + max(0.0, now - ts) * rate)
        if tok < 1.0:
            self.b[key] = (tok, now)
            return False
        self.b[key] = (tok - 1.0, now)
        if len(self.b) > MAX_DEDUPE:
            for k in sorted(self.b, key=lambda k: self.b[k][1])[:len(self.b) // 4]:
                self.b.pop(k, None)
        return True


class Engine:
    """Stateful matcher/deduper. `emit(kind, key, payload, now)` stores; `update(event_id, data)` rewrites data.
    Feed with on_packet(pkt, now); call tick(now) ~1/s from the worker thread (timeouts, flood report).
    emit kinds: 'dns' (dns_query), 'syn' (syn_in), 'dot' (dns_encrypted), 'flood' (sniffer_flood summary)."""
    def __init__(self, local, emit, update):
        self.local, self.emit, self.update = local, emit, update
        self.lock = threading.Lock()
        self.pending = {}      # (id, qname) -> query dict
        self.seen_pkts = {}    # raw-packet dedupe (lo shows packets twice, multi-iface)
        self.stub_seen = {}    # domain -> ts of last query to the loopback stub resolver (127.0.0.53 etc.)
        self.dns_dd = {}       # (domain, host) -> {id, ts, data, dirty}
        self.syn_dd = {}       # (src, dport) -> {id, ts, data, dirty}
        self.dot_dd = {}       # (dst_ip, dport) -> {id, ts, data, dirty}
        self.rl = RateLimiter()
        self.hours = {}        # hour bucket -> rows admitted (rolling 24h daily ceiling)
        self.flood = {"dropped": 0, "by_src": {}, "by_kind": {}, "reasons": {}, "since": None}
        self.last_flood = 0.0
        self.packets = 0
        self.stats = {"dns_events": 0, "syn_events": 0, "deduped": 0, "forwarded": 0, "rate_limited": 0,
                      "queue_dropped": 0, "ignored_transit": 0}

    # --- rate limiting (A1-10) ---
    def _admit(self, kind, rl_key, now):
        """True if a NEW row may be stored for this source; otherwise count it for the flood summary."""
        h = int(now // 3600)
        if len(self.hours) > 30:
            for k in [k for k in self.hours if k <= h - 24]: self.hours.pop(k, None)
        day = sum(v for k, v in self.hours.items() if k > h - 24)
        reason = None
        if day >= DAILY_CEILING:
            reason = "daily_ceiling"
        else:
            burst, rate = RL_LOCAL if rl_key == "local" else RL_REMOTE
            if not self.rl.allow("src:" + rl_key, burst, rate, now):
                reason = "per_source"
            elif not self.rl.allow("global", RL_GLOBAL[0], RL_GLOBAL[1], now):
                reason = "global"
        if reason is None:
            self.hours[h] = self.hours.get(h, 0) + 1
            return True
        f = self.flood
        f["since"] = f["since"] or now
        f["dropped"] += 1
        f["reasons"][reason] = f["reasons"].get(reason, 0) + 1
        f["by_kind"][kind] = f["by_kind"].get(kind, 0) + 1
        if rl_key in f["by_src"] or len(f["by_src"]) < 1000:
            f["by_src"][rl_key] = f["by_src"].get(rl_key, 0) + 1
        self.stats["rate_limited"] += 1
        return False

    # --- packet path (sniffer thread) ---
    def on_packet(self, pkt, now=None):
        now = now or time.time()
        self.packets += 1
        try:
            r = parse_packet(pkt)
        except Exception:
            return
        if not r:
            return
        kind, p = r
        try:
            with self.lock:
                if kind == "syn":
                    self._syn(p, now)
                else:
                    self._dns(p, now)
        except Exception:
            log.debug("packet handling failed", exc_info=True)

    def _dup_pkt(self, key, now):
        t = self.seen_pkts.get(key)
        if t and now - t < PKT_DUP_S:
            return True
        self.seen_pkts[key] = now
        if len(self.seen_pkts) > MAX_DEDUPE:
            self._prune(self.seen_pkts, now, PKT_DUP_S)
        return False

    def _syn(self, p, now):
        src_local, dst_local = self.local.is_local(p["src_ip"]), self.local.is_local(p["dst_ip"])
        if src_local and not _is_loopback(p["dst_ip"]) and p["dst_port"] in ENCRYPTED_DNS_PORTS:
            return self._dot(p, now)
        if not dst_local or src_local:
            return
        key = (p["src_ip"], p["dst_port"])
        e = self.syn_dd.get(key)
        if e and now - e["ts"] < SYN_DEDUPE_S:
            e["data"]["count"] += 1; e["dirty"] = True; self.stats["deduped"] += 1
            return
        if not self._admit("syn", src_prefix(p["src_ip"]), now):
            return
        self.syn_dd[key] = {"id": None, "ts": now, "dirty": False, "data": {"iface": p["iface"], "count": 1}}
        if len(self.syn_dd) > MAX_DEDUPE:
            self._prune(self.syn_dd, now, SYN_DEDUPE_S)
        self._out("syn", key, p, now)

    def _dot(self, p, now):
        """Outbound connection to an encrypted-DNS port (DoT 853): lookups over it are invisible to us."""
        key = (p["dst_ip"], p["dst_port"])
        e = self.dot_dd.get(key)
        if e and now - e["ts"] < DOT_DEDUPE_S:
            e["data"]["count"] += 1; e["dirty"] = True; self.stats["deduped"] += 1
            return
        if not self._admit("dot", "local", now):
            return
        self.dot_dd[key] = {"id": None, "ts": now, "dirty": False, "data": {"iface": p["iface"], "count": 1}}
        if len(self.dot_dd) > MAX_DEDUPE:
            self._prune(self.dot_dd, now, DOT_DEDUPE_S)
        self._out("dot", key, p, now)

    def _mark_forwarded(self, q, now):
        """systemd-resolved (A2-04): one lookup = app->127.0.0.53 on lo AND resolved->upstream on wlo1/nordlynx.
        Count the stub query; an upstream query for the same name shortly after a stub query is its forwarded copy.
        Direct queries to an external resolver (no stub query seen) are still counted."""
        if _is_loopback(q["dst_ip"]):
            self.stub_seen[q["domain"]] = now
            if len(self.stub_seen) > MAX_DEDUPE:
                self._prune(self.stub_seen, now, STUB_FORWARD_S)
        elif self.local.is_local(q["src_ip"]):
            t = self.stub_seen.get(q["domain"])
            if t is not None and now - t <= STUB_FORWARD_S:
                q["forwarded"] = True

    def _dns(self, p, now):
        if self._dup_pkt((p["src_ip"], p["dst_ip"], p["src_port"], p["id"], p["qr"], p["domain"]), now):
            return
        k = (p["id"], p["domain"])
        if not p["qr"]:
            if k not in self.pending and len(self.pending) < MAX_PENDING:
                p["ts"] = now
                self._mark_forwarded(p, now)
                self.pending[k] = p
            return
        q = self.pending.pop(k, None)
        if q is None:   # response without a seen query: reconstruct query direction
            q = dict(p, src_ip=p["dst_ip"], dst_ip=p["src_ip"], src_port=p["dst_port"], dst_port=p["src_port"], ts=now)
            q.pop("forwarded", None)
            self._mark_forwarded(q, now)
        q = dict(q, answers=p.get("answers", []), rcode=p.get("rcode"))
        self._dns_done(q, now)

    def _dns_done(self, q, now):
        src_local = self.local.is_local(q["src_ip"])
        if not src_local and not self.local.is_local(q["dst_ip"]):
            self.stats["ignored_transit"] += 1      # neither end is this host: not ours to record
            return
        host = "local" if src_local else q["src_ip"]
        key = (q["domain"], host)
        e = self.dns_dd.get(key)
        if q.get("forwarded"):                      # resolver's upstream copy: merge answers, never count
            self.stats["forwarded"] += 1
            if e:
                self._merge_answers(e, q)
            return
        if e and now - e["ts"] < DNS_DEDUPE_S:
            e["data"]["count"] += 1; e["dirty"] = True; self.stats["deduped"] += 1
            self._merge_answers(e, q)
            return
        if not self._admit("dns", "local" if src_local else src_prefix(q["src_ip"]), now):
            return
        data = {"qtype": q["qtype"], "iface": q.get("iface"), "answers": list(q.get("answers") or []),
                "rcode": q.get("rcode"), "count": 1, "transport": q.get("transport", "udp")}
        self.dns_dd[key] = {"id": None, "ts": now, "dirty": False, "data": data}
        if len(self.dns_dd) > MAX_DEDUPE:
            self._prune(self.dns_dd, now, DNS_DEDUPE_S)
        self._out("dns", key, q, now)

    @staticmethod
    def _merge_answers(e, q):
        d = e["data"]
        have = {(a["type"], a["value"]) for a in d.get("answers") or []}
        for a in q.get("answers") or []:
            if (a["type"], a["value"]) not in have and len(d.setdefault("answers", [])) < 32:
                d["answers"].append(a); e["dirty"] = True
        if q.get("rcode") and not d.get("rcode"):
            d["rcode"] = q["rcode"]; e["dirty"] = True

    def _out(self, kind, key, p, now):
        self.emit(kind, key, p, now)   # queued; emit() must be cheap

    # --- worker thread ---
    def tick(self, now=None):
        now = now or time.time()
        with self.lock:
            expired = [k for k, q in self.pending.items() if now - q["ts"] >= QUERY_TIMEOUT_S]
            for k in expired:
                q = self.pending.pop(k)
                self._dns_done(dict(q, answers=[], rcode=None), now)
            f = self.flood
            if f["dropped"] and now - self.last_flood >= FLOOD_REPORT_S:
                top = sorted(f["by_src"].items(), key=lambda kv: -kv[1])[:10]
                summary = {"dropped": f["dropped"], "since": f["since"], "until": now, "by_kind": dict(f["by_kind"]),
                           "reasons": dict(f["reasons"]), "top_sources": [{"source": s, "dropped": n} for s, n in top]}
                self.flood = {"dropped": 0, "by_src": {}, "by_kind": {}, "reasons": {}, "since": None}
                self.last_flood = now
                self._out("flood", None, summary, now)   # bypasses the limiter: at most one per FLOOD_REPORT_S

    def flush(self, now=None):
        """Write updated counts/answers of deduped events back to their stored rows; prune old entries."""
        now = now or time.time()
        todo = []
        with self.lock:
            for dd, win in ((self.dns_dd, DNS_DEDUPE_S), (self.syn_dd, SYN_DEDUPE_S), (self.dot_dd, DOT_DEDUPE_S)):
                for e in dd.values():
                    if e["dirty"] and e["id"]:
                        todo.append((e["id"], json.dumps(e["data"]))); e["dirty"] = False
                self._prune(dd, now, win * 2, keep_dirty=True)
            self._prune(self.seen_pkts, now, PKT_DUP_S)
            self._prune(self.stub_seen, now, STUB_FORWARD_S)
        for eid, data in todo:
            try:
                self.update(eid, data)
            except Exception:
                log.exception("flush")

    @staticmethod
    def _prune(d, now, age, keep_dirty=False):
        for k in [k for k, v in d.items()
                  if now - (v if isinstance(v, float) else v["ts"]) > age
                  and not (keep_dirty and not isinstance(v, float) and v["dirty"])]:
            d.pop(k, None)


# ---------------------------------------------------------------- runtime
_state = {"mode": "starting", "iface": [], "pps": 0.0, "detail": "not started"}
_q = queue.Queue(maxsize=10000)
_local = LocalAddrs()
_started = False
_engine = None


_iq = queue.Queue(maxsize=1000)      # src IPs awaiting background lookup_ip()
_ilock = threading.Lock()
_syn_intel = {}                      # ip -> (ts, {rdns, org, asn, tags}) ; bounded MAX_SYN_INTEL
_syn_wait = {}                       # ip -> [(event_id, dedupe_key, event_dict)] awaiting enrichment
_ithread = {"started": False}


def _offline_intel(rep, ip):
    """Fast in-memory intel for the insert path: country + tor tag."""
    out = {"tags": []}
    if not rep:
        return out
    try:
        c = rep.country(ip)
        if c: out["country"] = c
    except Exception:
        pass
    try:
        if rep.is_tor(ip): out["tags"].append("tor")
    except Exception:
        pass
    return out


def _cached_intel(ip, now):
    with _ilock:
        e = _syn_intel.get(ip)
    return e[1] if e and now - e[0] < SYN_INTEL_TTL else None


def _merge_intel(data, info):
    for k in ("rdns", "org", "asn"):
        if info.get(k) and not data.get(k): data[k] = info[k]
    for k in ("rdns_verified", "fcrdns"):        # botfilter only trusts a scanner PTR if forward-confirmed
        if info.get(k) is True: data[k] = True
    tags = list(data.get("tags") or [])
    for t in info.get("tags") or []:
        if t not in tags: tags.append(t)
    data["tags"] = tags
    data["enriched"] = True


def _request_intel(ip, eid, key, ev):
    """Remember a stored syn_in event and queue its src IP for one background lookup (never blocks)."""
    _start_intel_thread()
    with _ilock:
        w = _syn_wait.get(ip)
        if w is not None:
            if len(w) < 50: w.append((eid, key, ev))
            return
        if len(_syn_wait) >= MAX_SYN_WAIT:
            return
        _syn_wait[ip] = [(eid, key, ev)]
    try:
        _iq.put_nowait(ip)
    except queue.Full:
        with _ilock: _syn_wait.pop(ip, None)


def _intel_worker():
    while True:
        try:
            ip = _iq.get()
            rep, bf = _mod("intel.reputation"), _mod("detectors.botfilter")
            info = {}
            if rep:
                try:
                    from core import config
                    if config.get("syn_rdns", False):   # privacy default: off
                        r = rep.lookup_ip(ip) or {}    # rdns 2s timeout, cached in kv; ASN only if online_lookups
                        info = {k: r.get(k) for k in ("rdns", "org", "asn", "rdns_verified", "fcrdns")}
                        info["tags"] = [t for t in (r.get("tags") or []) if t not in ("private", "loopback")]
                except Exception:
                    log.debug("lookup_ip failed", exc_info=True)
            now = time.time()
            with _ilock:
                if len(_syn_intel) >= MAX_SYN_INTEL:
                    for k in [k for k, v in _syn_intel.items() if now - v[0] >= SYN_INTEL_TTL] or list(_syn_intel):
                        _syn_intel.pop(k, None)
                _syn_intel[ip] = (now, info)
                waiting = _syn_wait.pop(ip, [])
            for eid, key, ev in waiting:
                _apply_intel(eid, key, ev, info, bf)
        except Exception:
            log.exception("syn intel worker")
            time.sleep(1)


def _apply_intel(eid, key, ev, info, bf):
    data = dict(ev.get("data") or {}); _merge_intel(data, info)
    noise = ev.get("is_noise") or 0
    if bf and not noise:
        try:
            nz, why = _reclassify(bf, dict(ev, source="sniffer", kind="syn_in", data=data))
            if nz:
                noise = 1; data["noise_reason"] = why
        except Exception:
            pass
    eng = _engine
    if eng is not None:
        with eng.lock:
            e = eng.syn_dd.get(key)
            if e and e.get("id") == eid:
                d = e["data"]
                for k in ("rdns", "org", "asn", "rdns_verified", "fcrdns", "tags", "enriched", "noise_reason"):
                    if k in data: d[k] = data[k]
                data["count"] = d.get("count", 1)
    c = db.conn()
    c.execute("UPDATE events SET data=?, is_noise=? WHERE id=?", (json.dumps(data), noise, eid)); c.commit()


def _reclassify(bf, ev):
    """Re-run the bot filter on an already-counted event without bumping its stats again (A2-16).
    Uses classify(ev, count=False) if botfilter supports it, else its uncounted _classify()."""
    try:
        return bf.classify(ev, count=False)
    except TypeError:
        pass
    inner = getattr(bf, "_classify", None)
    return inner(ev) if inner else (False, "")


def _start_intel_thread():
    if _ithread["started"]: return
    with _ilock:
        if _ithread["started"]: return
        _ithread["started"] = True
    threading.Thread(target=_intel_worker, name="sniffer-intel", daemon=True).start()


def _queue_emit(kind, key, p, now):
    try:
        _q.put_nowait((kind, key, p, now))
    except queue.Full:
        if _engine is not None:
            _engine.stats["queue_dropped"] += 1


def _db_update(eid, data):
    c = db.conn(); c.execute("UPDATE events SET data=? WHERE id=?", (data, eid)); c.commit()


def _insert(kind, key, p, now):
    """Build and store an event (worker thread). Links the stored id into the dedupe entry."""
    rep, bf = _mod("intel.reputation"), _mod("detectors.botfilter")
    eng = _engine
    if kind == "flood":
        return _insert_flood(p, now)
    dd = {"dns": eng.dns_dd, "syn": eng.syn_dd, "dot": eng.dot_dd}[kind]
    with eng.lock:
        entry = dd.get(key)
        data = dict(entry["data"]) if entry else {}
    if kind == "dot":
        lists = []
        try:
            lists = list(rep.is_bad_ip(p["dst_ip"]) or []) if rep else []
        except Exception:
            pass
        data["blocklists"] = lists
        ev = dict(ts=now, severity=2 if lists else 1, direction="out", src_ip=p["src_ip"], src_port=p["src_port"],
                  dst_ip=p["dst_ip"], dst_port=p["dst_port"], proto="tcp", data=data,
                  summary=f"Encrypted DNS (DoT) to {p['dst_ip']}:{p['dst_port']} — lookups not visible to SENTINEL")
        src, ek = "sniffer", "dns_encrypted"
    elif kind == "dns":
        lists = []
        try:
            lists = list(rep.is_bad_domain(p["domain"]) or []) if rep else []
        except Exception:
            pass
        data["blocklists"] = lists
        ans = [a["value"] for a in data.get("answers") or [] if a["type"] in ("A", "AAAA")]
        summary = f"{p['qtype']} {p['domain']}" + (f" -> {', '.join(ans[:3])}" if ans else "") + \
            (f" [{data['rcode']}]" if data.get("rcode") not in (None, "NOERROR") else "") + \
            (" (no response)" if data.get("rcode") is None else "")
        ev = dict(ts=p.get("ts", now), severity=2 if lists else 0,
                  direction="out" if _local.is_local(p["src_ip"]) else "in",
                  src_ip=p["src_ip"], src_port=p["src_port"], dst_ip=p["dst_ip"], dst_port=p["dst_port"],
                  proto=data.get("transport") or "udp", domain=p["domain"], summary=summary, data=data)
        src, ek = "dns", "dns_query"
    else:
        lists = []
        try:
            lists = list(rep.is_bad_ip(p["src_ip"]) or []) if rep else []
        except Exception:
            pass
        data["blocklists"] = lists
        cached = _cached_intel(p["src_ip"], now)
        for k, v in _offline_intel(rep, p["src_ip"]).items():
            if k == "tags": data["tags"] = list(dict.fromkeys(list(data.get("tags") or []) + v))
            else: data[k] = v
        if cached is not None: _merge_intel(data, cached)
        ev = dict(ts=now, severity=2 if lists else 0, direction="in", src_ip=p["src_ip"], src_port=p["src_port"],
                  dst_ip=p["dst_ip"], dst_port=p["dst_port"], proto="tcp", data=data,
                  summary=f"Inbound SYN {p['src_ip']} -> port {p['dst_port']}")
        src, ek = "sniffer", "syn_in"
    ev["source"], ev["kind"] = src, ek
    if bf:
        try:
            noise, reason = bf.classify(ev)
            ev["is_noise"] = 1 if noise else 0
            if noise and reason:
                data["noise_reason"] = reason
        except Exception:
            pass
    ev.pop("source"); ev.pop("kind")
    stored = db.insert_event(src, ek, **ev)
    if kind == "syn" and not data.get("enriched") and not stored.get("is_noise"):
        _request_intel(p["src_ip"], stored["id"], key, dict(ev, data=dict(data), is_noise=stored.get("is_noise")))
    with eng.lock:
        entry = dd.get(key)
        if entry:
            entry["id"] = stored["id"]
            entry["data"].update({k: v for k, v in data.items() if k not in entry["data"]})
            entry["dirty"] = entry["dirty"] or entry["data"].get("count", 1) > 1
    sk = {"dns": "dns_events", "syn": "syn_events", "dot": "dot_events"}[kind]
    eng.stats[sk] = eng.stats.get(sk, 0) + 1


def _insert_flood(s, now):
    """One summary row + one alert for everything the rate limiter dropped in the last window (A1-10)."""
    top = s["top_sources"][0]["source"] if s["top_sources"] else ""
    srcs = ", ".join(f"{t['source']} ({t['dropped']})" for t in s["top_sources"][:5])
    reasons = ", ".join(f"{k}={v}" for k, v in s["reasons"].items())
    summary = f"Sniffer rate limit: {s['dropped']} events not stored ({reasons}); top sources: {srcs}"
    ev = db.insert_event("sniffer", "sniffer_flood", ts=now, severity=3, direction="in", summary=summary[:500],
                         data=s)
    try:
        db.raise_alert("sniffer_flood", 3, "Packet flood: sniffer is rate-limiting events",
                       entity=top if top != "local" else "this host",
                       description=summary[:1000] + ". Spoofed DNS/SYN floods can be used to fill the disk or bury "
                       "real events. Repeats beyond the limit are counted here, not stored individually.",
                       event_ids=[ev["id"]], data={"mitre": "T1498", "mitre_name": "Network Denial of Service",
                                                   "rule_name": "Sniffer flood / rate limit", "evidence": s},
                       dedup_window=3600)
    except Exception:
        log.exception("flood alert")
    _engine.stats["flood_events"] = _engine.stats.get("flood_events", 0) + 1


def _open_sniffer(ifaces):
    from scapy.all import AsyncSniffer, conf
    from scapy.arch.common import compile_filter
    ok = []
    for i in ifaces:
        try:
            compile_filter(BPF, iface=i); ok.append(i)
        except Exception as e:
            log.info("skip iface %s: %s", i, e)
    if not ok:
        raise RuntimeError("no capturable interfaces")
    # A1-11: never put the NIC into promiscuous mode — we only need traffic to/from this host.
    conf.sniff_promisc = False
    s = conf.L2listen(iface=ok[0], filter=BPF, promisc=False)   # privilege probe (raises PermissionError)
    s.close()
    sn = AsyncSniffer(iface=ok, filter=BPF, prn=lambda p: _engine.on_packet(p), store=False, promisc=False)
    sn.start()
    return sn, ok


def _worker():
    global _engine
    try:
        import scapy.all  # noqa: F401
    except Exception as e:
        _state.update(mode="unavailable", detail=f"scapy unavailable: {e}")
        registry.health.set(NAME, False, _state["detail"])
        return
    _local.refresh(force=True)
    _engine = Engine(_local, _queue_emit, _db_update)
    sn, last_try = None, 0
    t_metric = t_flush = t_iface = time.time()
    last_pk = 0
    while True:
        try:
            now = time.time()
            # (re)start capture when stopped or interface set changed (VPN up/down)
            if now - t_iface >= 15 or sn is None:
                t_iface = now
                _local.refresh()
                want = [i for i in _local.ifaces]
                if sn is not None and (sorted(want) != sorted(_state["iface"]) or not getattr(sn, "running", True)):
                    try: sn.stop(join=False)
                    except Exception: pass
                    sn = None
                if sn is None and now - last_try >= (60 if _state["mode"] == "unprivileged" else 15):
                    last_try = now
                    try:
                        sn, ok = _open_sniffer(want)
                        _state.update(mode="capture", iface=ok, detail=f"capturing on {', '.join(ok)}")
                        registry.health.set(NAME, True, _state["detail"])
                    except PermissionError:
                        sn = None
                        _state.update(mode="unprivileged", iface=[], detail=NO_PRIV)
                        registry.health.set(NAME, False, NO_PRIV)
                    except Exception as e:
                        sn = None
                        _state.update(mode="unavailable", iface=[], detail=f"capture failed: {e}")
                        registry.health.set(NAME, False, _state["detail"])
            # drain emitted events
            deadline = time.time() + 1.0
            while True:
                try:
                    item = _q.get(timeout=max(0.05, deadline - time.time()))
                except queue.Empty:
                    break
                try:
                    _insert(*item)
                except Exception:
                    log.exception("insert")
                if time.time() >= deadline:
                    break
            now = time.time()
            _engine.tick(now)
            if now - t_flush >= 5:
                t_flush = now; _engine.flush(now)
            if now - t_metric >= 5:
                pk = _engine.packets
                _state["pps"] = round((pk - last_pk) / (now - t_metric), 2)
                last_pk, t_metric = pk, now
                if _state["mode"] == "capture":
                    db.record_metric("net.pps", _state["pps"], {"mode": _state["mode"]})
                    registry.health.set(NAME, True, _state["detail"])
        except Exception as e:
            log.exception("sniffer loop")
            registry.health.set(NAME, False, f"loop error: {e}")
            time.sleep(2)


def start():
    global _started
    if _started:
        return
    _started = True
    threading.Thread(target=_worker, name="sniffer", daemon=True).start()


def status():
    return {"ok": _state["mode"] == "capture", "detail": _state["detail"], "mode": _state["mode"],
            "iface": _state["iface"], "pps": _state["pps"]}


# ---------------------------------------------------------------- HTTP
def _since(default):
    v = _arg("since", None)
    if v is None: return default
    return time.time() - v if v < 1e9 else v


def _arg(name, default, cast=float):
    try:
        v = request.args.get(name)
        return cast(v) if v not in (None, "") else default
    except ValueError:
        return default


@bp.get("/recent")
def api_recent():
    limit = max(1, min(int(_arg("limit", 200, int)), 2000))
    return jsonify(db.query_events(source="dns", kind="dns_query", limit=limit, since=_since(None),
                                   include_noise=request.args.get("noise") == "1",
                                   search=request.args.get("q") or None))


@bp.get("/top")
def api_top():
    since = _since(time.time() - 86400)
    limit = max(1, min(int(_arg("limit", 25, int)), 500))
    q = ("SELECT domain, SUM(COALESCE(json_extract(data,'$.count'),1)) AS n, MAX(ts) AS last_ts, "
         "SUM(CASE WHEN json_extract(data,'$.rcode')='NXDOMAIN' THEN 1 ELSE 0 END) AS nx "
         "FROM events WHERE source='dns' AND kind='dns_query' AND ts>=? AND domain IS NOT NULL")
    if request.args.get("noise") != "1":
        q += " AND is_noise=0"
    q += " GROUP BY domain ORDER BY n DESC LIMIT ?"
    rep = _mod("intel.reputation")
    out = []
    for r in db.conn().execute(q, (since, limit)):
        lists = []
        if rep:
            try: lists = list(rep.is_bad_domain(r[0]) or [])
            except Exception: pass
        out.append({"domain": r[0], "count": int(r[1] or 0), "last_ts": r[2], "nx": int(r[3] or 0),
                    "blocklists": lists})
    return jsonify(out)


def dns_query_stats(since, include_noise=False):
    """THE definition of "DNS queries" (A2-04): lookups made by applications, i.e. SUM(data.count) of dns_query rows
    (the resolver's forwarded upstream copies are never counted). /api/summary should use this too."""
    q = ("SELECT COALESCE(SUM(COALESCE(json_extract(data,'$.count'),1)),0), COUNT(*), COUNT(DISTINCT domain) "
         "FROM events WHERE source='dns' AND kind='dns_query' AND ts>=?" + ("" if include_noise else " AND is_noise=0"))
    n, rows, uniq = db.conn().execute(q, (since,)).fetchone()
    return {"queries": int(n or 0), "rows": int(rows or 0), "unique_domains": int(uniq or 0), "since": since}


@bp.get("/stats")
def api_stats():
    return jsonify(dns_query_stats(_since(time.time() - 86400), request.args.get("noise") == "1"))


@bp.get("/syn")
def api_syn():
    limit = max(1, min(int(_arg("limit", 200, int)), 2000))
    return jsonify(db.query_events(source="sniffer", kind="syn_in", limit=limit,
                                   since=_since(time.time() - 3600), include_noise=True))


@bp.get("/status")
def api_status():
    st = dict(_state)
    if _engine:
        st.update(packets=_engine.packets, **_engine.stats)
    return jsonify(st)
