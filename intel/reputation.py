"""Threat intelligence: offline blocklists, offline GeoIP country, on-demand rDNS, optional online reputation.

PRIVACY: offline functions (is_bad_ip, is_bad_domain, is_bad_url, country) never touch the network.
DOWNLOADS: every download goes through _download(), which refuses unless config "feed_updates" is True
(default False: the owner forbids downloads without permission). With it off, only cached files in data/intel/ load.
lookup_ip() performs a reverse-DNS (PTR) query through the system resolver unless rdns=False. That query reaches
the target's (possibly attacker-run) reverse zone, so it counts as outbound contact: call it only when the user
investigates an entity (detectors should use is_bad_ip/country). result["sources"]["contacted"] lists every
outbound contact the call actually made (empty list = fully offline, e.g. served from cache). ASN/org (Team Cymru DNS) is queried only
when online=True AND config "online_lookups" is True (never from background callers that use the default
online=False, e.g. the sniffer's automatic SYN-source enrichment). AbuseIPDB / VirusTotal are queried only when online=True AND
config "online_lookups" is True AND the API key exists. Feed downloads leak nothing about local traffic.

Python API (callers must try/except and handle None):
  lookup_ip(ip, online=False, rdns=True) -> {ip, is_private, rdns, rdns_verified?, asn, org, country, blocklists[], score 0-100, tags[], sources{}}
      rdns_verified (only when rdns=True and a PTR name exists, public IPs only): True iff the PTR name forward-resolves
      to the same IP (FCrDNS, cached, <=FCRDNS_MAX queries/min). asn/org come from cache when no online lookup runs.
  cached_asn(ip) -> {asn, org, ...} | {}  (cache only, never sends anything)
  lookup_domain(domain, online=False) -> {domain, blocklists[], score, tags[], sources{}, matched{feed: matched_name}}
  is_bad_ip(ip) -> [feed names]          (fast in-memory, ~µs; [] for private/invalid)
  is_bad_domain(domain) -> [feed names]  (matches domain and its parent domains)
  is_bad_url(url) -> [feed names]        (exact URL in OpenPhish + host match)
  is_tor(ip) -> bool
  country(ip) -> 'US' | None             (offline DB-IP lite; None if not loaded / private)
  refresh(force=False)                   (background feed refresh)

HTTP (blueprint "intel", mounted at /api/intel). Every route rejects cross-site requests (403) by Sec-Fetch-Site
(cross-site/same-site), a foreign Origin, or a foreign Referer, because GET /ip and /domain have side effects
(PTR query, kv cache write, and with online=1 third-party API calls that spend the user's quota).
  GET  /api/intel/ip/<ip>[?online=1][&rdns=0] -> lookup_ip dict (400 {"error"} on invalid IP); rdns=0 = no PTR query
  GET  /api/intel/domain/<domain>[?online=1]  -> lookup_domain dict (400 on invalid domain)
  POST /api/intel/bulk  {"ips":[...], "domains":[...]}  (offline only, max 500 each)
       -> {"ips": {ip: {"blocklists":[], "country":str|null, "tor":bool}}, "domains": {d: {"blocklists":[]}}}
  GET  /api/intel/feeds -> {"feeds":[{name, kind ('ip'|'cidr'|'domain'|'url'|'tag'), description, url, provenance
                             ('primary'|'mirror', of the CACHED data; url = where it came from), next_source {url,
                             provenance} (what the next refresh would use), weight, entries, last_updated (epoch|null), ok, error}],
                             "country_db": {loaded, ranges, file, last_updated, attribution},
                             "refreshing": bool, "feed_updates": bool}
  POST /api/intel/feeds/refresh -> {"started": true} (forces re-download in background); 403 when feed_updates is off
  status()/health detail always states the feed mode ("offline: feed updates disabled" | "feed updates on") and the
  feed age (newest/oldest cached feed), and flags feeds older than STALE_AFTER as stale.

URLhaus provenance: the abuse.ch primary export needs an Auth-Key. When config api_keys["abusech"] is set the primary
(PRIMARY_SOURCES, key sent only to abuse.ch in the "Auth-Key" header, never in the URL) is used and the cached data is
recorded as provenance "primary"; otherwise the malware-filter mirror is used and recorded as "mirror". The provenance
of the cached file is kept in a sidecar <name>.src.json. A failing primary download never falls back to the mirror
(cached copy stays in use, error shown). Downloads of either source still require feed_updates=true.
"""
from array import array
import bisect, concurrent.futures, csv, datetime, gzip, io, ipaddress, json, logging, os, re, socket
import threading, time, urllib.error, urllib.parse, urllib.request

from core import config, db, registry

log = logging.getLogger("intel")
DIR = os.path.join(config.DATA, "intel")
UA = "SENTINEL-SOC/1.0 (local threat-intel feed fetcher)"
FEED_MAX_AGE = 12 * 3600
CC_MAX_AGE = 35 * 86400
RDNS_TTL = 86400
ONLINE_TTL = 86400

# name, kind, url, weight (score contribution), description
FEEDS = [
    ("feodo", "ip", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", 90, "abuse.ch Feodo Tracker botnet C2"),
    ("spamhaus_drop", "cidr", "https://www.spamhaus.org/drop/drop.txt", 80, "Spamhaus DROP (hijacked/criminal netblocks)"),
    ("spamhaus_dropv6", "cidr", "https://www.spamhaus.org/drop/dropv6.txt", 80, "Spamhaus IPv6 DROP"),
    ("firehol_level1", "cidr", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
     55, "FireHOL level1 (aggregate of high-confidence lists; private ranges excluded)"),
    ("et_compromised", "ip", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", 60,
     "Emerging Threats compromised hosts"),
    ("ipsum_l3", "ip", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", 50,
     "IPsum level 3 (IP on 3+ public blocklists)"),
    ("cins_badguys", "ip", "https://cinsscore.com/list/ci-badguys.txt", 40, "CINS Army bad-reputation IPs (scanners/attackers)"),
    ("urlhaus", "domain", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", 80,
     "URLhaus malware hosts (third-party malware-filter mirror; abuse.ch direct export needs an Auth-Key)"),
    ("openphish", "url", "https://openphish.com/feed.txt", 85, "OpenPhish community phishing URLs"),
    ("certpl_phish", "domain", "https://hole.cert.pl/domains/v2/domains.txt", 75, "CERT Polska phishing/scam domains"),
    ("tor_exit", "tag", "https://check.torproject.org/torbulkexitlist", 25, "Tor exit nodes (tag; not malicious per se)"),
]
FEED_BY_NAME = {f[0]: f for f in FEEDS}
WEIGHT = {f[0]: f[3] for f in FEEDS}
MIRRORED = {"urlhaus"}          # default URL above is not the original publisher
# Original-publisher sources that need the owner's API key: name -> (url, api_keys entry, auth header)
PRIMARY_SOURCES = {"urlhaus": ("https://urlhaus.abuse.ch/downloads/hostfile/", "abusech", "Auth-Key")}
STALE_AFTER = 7 * 86400         # feed data older than this is called out as stale in the health detail
# Update sanity check: a fresh download that shrinks a feed below this fraction of the cached one is rejected
# (truncated/poisoned mirror); the cached copy stays in use.
MIN_KEEP_RATIO, MIN_RATIO_BASE = 0.3, 100

# Shared hosting / platform hostnames: phishing URLs on these must not flag the whole host.
SHARED_HOSTS = {
    "docs.google.com", "sites.google.com", "drive.google.com", "forms.gle", "storage.googleapis.com", "google.com",
    "www.google.com", "firebasestorage.googleapis.com", "script.google.com", "github.com", "raw.githubusercontent.com",
    "gist.github.com", "dropbox.com", "www.dropbox.com", "dl.dropboxusercontent.com", "onedrive.live.com", "1drv.ms",
    "forms.office.com", "bit.ly", "t.co", "tinyurl.com", "ipfs.io", "dweb.link", "cloudflare-ipfs.com", "linktr.ee",
    "www.facebook.com", "facebook.com", "t.me", "telegra.ph", "discord.com", "cdn.discordapp.com", "pages.dev",
    "workers.dev", "web.app", "firebaseapp.com", "netlify.app", "vercel.app", "github.io", "weebly.com",
    "wixsite.com", "blogspot.com", "s3.amazonaws.com", "amazonaws.com", "notion.site", "canva.com", "www.canva.com",
    "sharepoint.com", "my.sharepoint.com", "outlook.office365.com", "login.microsoftonline.com", "microsoft.com",
    "apple.com", "paypal.com", "www.paypal.com", "yahoo.com", "mail.yahoo.com",
    # more multi-tenant hosting suffixes: a feed entry for the bare suffix would blocklist every customer
    "r2.dev", "framer.app", "framer.website", "webflow.io", "onrender.com", "glitch.me", "herokuapp.com",
    "azurewebsites.net", "appspot.com", "ngrok-free.app", "ngrok.io", "ngrok.app", "trycloudflare.com", "duckdns.org",
    "surge.sh", "fly.dev", "replit.app", "repl.co", "000webhostapp.com", "myshopify.com", "wordpress.com",
    "translate.goog", "gitlab.io", "blogspot.com", "googleapis.com", "cloudfront.net", "windows.net",
    "blob.core.windows.net", "web.core.windows.net", "amplifyapp.com", "godaddysites.com", "square.site",
    # core services this laptop uses constantly (bare registrable names only; subdomains can still match)
    "anthropic.com", "claude.ai", "claude.com", "githubusercontent.com", "cloudflare.com", "nordvpn.com",
}

CLOUD_PATTERNS = [
    (r"amazonaws\.com$|\.aws\b|awsglobalaccelerator", "cloud:aws"),
    (r"googleusercontent\.com$|1e100\.net$|\.google\.com$|bc\.googleusercontent", "cloud:google"),
    (r"cloudapp\.net$|azure|msedge\.net$|microsoft\.com$|\.msn\.net$", "cloud:microsoft"),
    (r"cloudflare", "cdn:cloudflare"), (r"akamai|akamaitechnologies|akamaiedge", "cdn:akamai"),
    (r"fastly", "cdn:fastly"), (r"digitalocean", "cloud:digitalocean"), (r"linode|akamai-linode", "cloud:linode"),
    (r"ovh\.(net|com|ca)$|\.ovh$", "cloud:ovh"), (r"hetzner|your-server\.de$", "cloud:hetzner"),
    (r"vultr", "cloud:vultr"), (r"oraclecloud|oracle\.com$", "cloud:oracle"), (r"contabo", "cloud:contabo"),
    (r"facebook\.com$|fbcdn\.net$|tfbnw\.net$", "cdn:meta"), (r"apple\.com$|aaplimg\.com$", "cdn:apple"),
    (r"edgecast|edgecastcdn|llnw|limelight", "cdn:other"), (r"tor-?exit|torexit|\.tor\.", "tor"),
]
CLOUD_RE = [(re.compile(p, re.I), t) for p, t in CLOUD_PATTERNS]
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")

# ------------------------------------------------------------------ in-memory state (swapped atomically)
_ip4 = {}       # feed -> set[int]
_ip6 = {}       # feed -> set[int]
_cidr4 = {}     # feed -> (starts list, ends list)
_cidr6 = {}
_domains = {}   # feed -> set[str]
_urls = {}      # feed -> set[str]
_tor = set()    # str ips
_feed_state = {}  # name -> {entries, last_updated, ok, error}
_cc = {"v4s": [], "v4e": [], "v4c": [], "v6s": [], "v6e": [], "v6c": [], "codes": [], "loaded": False, "file": None, "ts": None}
_refreshing = threading.Event()
_started = False
_lock = threading.Lock()
_pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="intel-rdns")
_mem_cache = {}  # (kind, key) -> (ts, value), bounded

# private/reserved networks that must never be considered "bad"
_EXCLUDE_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
    "::/8", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32")]


def _mc_get(k, ttl):
    v = _mem_cache.get(k)
    if v and time.time() - v[0] < ttl: return v[1]
    return None


def _mc_set(k, v):
    if len(_mem_cache) > 5000: _mem_cache.clear()
    _mem_cache[k] = (time.time(), v)


# ------------------------------------------------------------------ IP helpers
def _parse_ip(ip):
    """-> (version, int, ipaddress obj) or None. Accepts IPv4-mapped IPv6, strips %zone and [brackets]."""
    try:
        s = str(ip).strip().strip("[]").split("%")[0]
        a = ipaddress.ip_address(s)
        if a.version == 6 and a.ipv4_mapped: a = a.ipv4_mapped
        return a.version, int(a), a
    except Exception:
        return None


def _is_private(a):
    return bool(a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
                or a.is_unspecified or (a.version == 4 and a in ipaddress.ip_network("100.64.0.0/10")))


def _excluded_net(n):
    return any(n.version == e.version and n.overlaps(e) for e in _EXCLUDE_NETS)


def _build_ranges(nets):
    """Collapse networks into sorted, non-overlapping (starts, ends) int lists for bisect."""
    rng = []
    for n in ipaddress.collapse_addresses(nets):
        rng.append((int(n.network_address), int(n.broadcast_address)))
    rng.sort()
    return [r[0] for r in rng], [r[1] for r in rng]


def _in_ranges(rr, n):
    starts, ends = rr
    i = bisect.bisect_right(starts, n) - 1
    return i >= 0 and n <= ends[i]


# ------------------------------------------------------------------ feed download / parse
def _path(name):
    return os.path.join(DIR, f"{name}.txt")


def downloads_allowed():
    """Owner rule: no downloads without permission. Gate = config feed_updates (default False)."""
    try: return bool(config.get("feed_updates"))
    except Exception: return False


def _download(url, dest, timeout=60, max_bytes=80 << 20, headers=None):
    if not downloads_allowed():
        raise PermissionError("feed downloads disabled (feed_updates=false)")
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if r.status != 200: raise IOError(f"HTTP {r.status}")
        data = r.read(max_bytes + 1)
    if len(data) > max_bytes: raise IOError("feed too large")
    if not data.strip(): raise IOError("empty response")
    tmp = dest + ".part"
    with open(tmp, "wb") as f: f.write(data)
    os.replace(tmp, dest)
    return len(data)


def _lines(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.split("#", 1)[0].split(";", 1)[0].strip()
            if line: yield line


def _host_of(url):
    try:
        u = url if "://" in url else "http://" + url
        h = (urllib.parse.urlsplit(u).hostname or "").lower().rstrip(".")
        return h or None
    except Exception:
        return None


def _parse_feed(name, path=None):
    """Parse cached feed file into structures. Returns (kind, payload, count)."""
    _, kind, _, _, _ = FEED_BY_NAME[name]
    p = path or _path(name)
    if kind in ("ip", "tag"):
        s4, s6, raw = set(), set(), set()
        for line in _lines(p):
            tok = line.split()[0]
            pi = _parse_ip(tok)
            if not pi or _is_private(pi[2]): continue
            (s4 if pi[0] == 4 else s6).add(pi[1]); raw.add(str(pi[2]))
        return kind, (s4, s6, raw), len(s4) + len(s6)
    if kind == "cidr":
        n4, n6 = [], []
        for line in _lines(p):
            tok = line.split()[0]
            try: n = ipaddress.ip_network(tok, strict=False)
            except ValueError: continue
            if _excluded_net(n): continue
            # sanity cap: a corrupted/poisoned feed line like "8.0.0.0/7" must not blocklist a slice of the internet
            if n.prefixlen < (10 if n.version == 4 else 24): continue
            (n4 if n.version == 4 else n6).append(n)
        return kind, (_build_ranges(n4), _build_ranges(n6)), len(n4) + len(n6)
    if kind == "domain":
        s = set()
        for line in _lines(p):
            parts = line.split()
            d = parts[1] if len(parts) > 1 and parts[0] in ("0.0.0.0", "127.0.0.1") else parts[0]
            d = d.lower().rstrip(".")
            if d in ("localhost", "0.0.0.0") or d in SHARED_HOSTS or "." not in d: continue
            s.add(d)
        return kind, s, len(s)
    if kind == "url":
        urls, hosts = set(), set()
        for line in _lines(p):
            urls.add(line.strip())
            h = _host_of(line)
            if h and h not in SHARED_HOSTS and not _parse_ip(h): hosts.add(h)
        return kind, (urls, hosts), len(urls)
    raise ValueError(kind)


def _load_feed(name):
    global _ip4, _ip6, _cidr4, _cidr6, _domains, _urls, _tor
    st = _feed_state.setdefault(name, {"entries": 0, "last_updated": None, "ok": False, "error": None})
    p = _path(name)
    if not os.path.exists(p):
        return
    try:
        kind, payload, count = _parse_feed(name)
        with _lock:
            if kind == "ip":
                s4, s6, _ = payload
                _ip4 = {**_ip4, name: s4}; _ip6 = {**_ip6, name: s6}
            elif kind == "tag":
                _tor = payload[2]
            elif kind == "cidr":
                r4, r6 = payload
                _cidr4 = {**_cidr4, name: r4}; _cidr6 = {**_cidr6, name: r6}
            elif kind == "domain":
                _domains = {**_domains, name: payload}
            elif kind == "url":
                _urls = {**_urls, name: payload[0]}; _domains = {**_domains, name: payload[1]}
        st.update(entries=count, last_updated=os.path.getmtime(p), ok=count > 0)
        if count == 0: st["error"] = "no entries parsed"
    except Exception as e:
        log.exception("parse feed %s", name); st.update(ok=False, error=f"parse: {e}")


def _feed_source(name):
    """(url, headers, provenance) to download feed `name` from. Primary needs the owner's key (see PRIMARY_SOURCES)."""
    url = FEED_BY_NAME[name][2]
    if name in PRIMARY_SOURCES:
        purl, keyname, hdr = PRIMARY_SOURCES[name]
        try: key = (_keys().get(keyname) or "").strip()
        except Exception: key = ""
        if key: return purl, {hdr: key}, "primary"
    return url, {}, ("mirror" if name in MIRRORED else "primary")


def _src_path(name):
    return os.path.join(DIR, f"{name}.src.json")


def _cached_provenance(name):
    """Provenance of the cached file: sidecar written at download time, else the feed's default source."""
    try:
        with open(_src_path(name)) as f:
            j = json.load(f)
        if j.get("provenance") in ("primary", "mirror"): return j["provenance"], j.get("url")
    except Exception:
        pass
    return ("mirror" if name in MIRRORED else "primary"), FEED_BY_NAME[name][2]


def _refresh_feeds(force=False):
    allowed = downloads_allowed()
    if allowed: os.makedirs(DIR, exist_ok=True)
    for name, kind, _url, _, _ in FEEDS:
        st = _feed_state.setdefault(name, {"entries": 0, "last_updated": None, "ok": False, "error": None})
        p = _path(name)
        try:
            age = time.time() - os.path.getmtime(p) if os.path.exists(p) else None
            if allowed and (force or age is None or age > FEED_MAX_AGE):
                new = p + ".new"
                url, hdrs, prov = _feed_source(name)
                try:
                    try: n = _download(url, new, headers=hdrs)
                    except PermissionError: raise
                    except Exception as e:
                        raise IOError(f"{prov} source failed ({type(e).__name__}: {str(e)[:120]}); cached copy kept")
                    _, _, cnt = _parse_feed(name, new)
                    old = st.get("entries") or 0
                    if old >= MIN_RATIO_BASE and cnt < old * MIN_KEEP_RATIO:
                        raise IOError(f"update rejected: entries dropped {old} -> {cnt} (truncated or poisoned feed?)")
                    os.replace(new, p)
                    try:
                        with open(_src_path(name), "w") as f:
                            json.dump({"provenance": prov, "url": url, "ts": time.time()}, f)
                    except OSError:
                        log.warning("could not record provenance for %s", name)
                finally:
                    try: os.remove(new)
                    except OSError: pass
                st["error"] = None
                log.info("feed %s downloaded (%d bytes)", name, n)
                _load_feed(name)
            elif not st.get("entries"):
                _load_feed(name)
        except Exception as e:
            log.warning("feed %s download failed: %s", name, e)
            st["error"] = f"download: {e}"
            if not st.get("entries"): _load_feed(name)  # fall back to stale cache
            st["ok"] = bool(st.get("entries"))


# ------------------------------------------------------------------ country DB (DB-IP lite, CC-BY 4.0)
def _cc_file():
    return os.path.join(DIR, "dbip-country-lite.csv.gz")


def _download_country(force=False):
    CC_FILE = _cc_file()
    if not downloads_allowed(): return False
    os.makedirs(DIR, exist_ok=True)
    if not force and os.path.exists(CC_FILE) and time.time() - os.path.getmtime(CC_FILE) < CC_MAX_AGE:
        return False
    today = datetime.date.today()
    months = [today.replace(day=1)]
    months.append((months[0] - datetime.timedelta(days=1)).replace(day=1))
    last_err = None
    for m in months:
        url = f"https://download.db-ip.com/free/dbip-country-lite-{m:%Y-%m}.csv.gz"
        try:
            _download(url, CC_FILE + ".new", timeout=120, max_bytes=60 << 20)
            with gzip.open(CC_FILE + ".new", "rt") as g:  # validate
                if "," not in g.readline(): raise IOError("bad csv")
            os.replace(CC_FILE + ".new", CC_FILE)
            log.info("country db downloaded: %s", url)
            return True
        except Exception as e:
            last_err = e
            try: os.remove(CC_FILE + ".new")
            except OSError: pass
    raise IOError(f"country db download failed: {last_err}")


def _load_country():
    """Load into compact arrays: IPv4 as uint32, IPv6 by the high 64 bits (DB-IP v6 ranges are /64-aligned or coarser)."""
    global _cc
    CC_FILE = _cc_file()
    if not os.path.exists(CC_FILE): return
    v4s, v4e, v4c, v6s, v6e, v6c = array("I"), array("I"), array("H"), array("Q"), array("Q"), array("H")
    codes, idx = [], {}
    aton, pton, frm = socket.inet_aton, socket.inet_pton, int.from_bytes
    with gzip.open(CC_FILE, "rt", encoding="ascii", errors="replace") as g:
        for row in csv.reader(g):
            if len(row) < 3 or row[2] == "ZZ": continue
            a, b, c = row[0], row[1], row[2]
            ci = idx.get(c)
            if ci is None: ci = idx[c] = len(codes); codes.append(c)
            try:
                if ":" in a:
                    v6s.append(frm(pton(socket.AF_INET6, a)[:8], "big")); v6e.append(frm(pton(socket.AF_INET6, b)[:8], "big")); v6c.append(ci)
                else:
                    v4s.append(frm(aton(a), "big")); v4e.append(frm(aton(b), "big")); v4c.append(ci)
            except (OSError, OverflowError):
                continue
    for s, e, c in ((v4s, v4e, v4c), (v6s, v6e, v6c)):  # DB-IP is sorted; ensure anyway
        if any(s[i] > s[i + 1] for i in range(len(s) - 1)):
            z = sorted(zip(s, e, c)); s[:] = array(s.typecode, (x[0] for x in z)); e[:] = array(e.typecode, (x[1] for x in z)); c[:] = array(c.typecode, (x[2] for x in z))
    _cc = {"v4s": v4s, "v4e": v4e, "v4c": v4c, "v6s": v6s, "v6e": v6e, "v6c": v6c, "codes": codes,
           "loaded": len(v4s) > 0, "file": CC_FILE, "ts": os.path.getmtime(CC_FILE)}
    log.info("country db loaded: %d v4 / %d v6 ranges", len(v4s), len(v6s))


# ------------------------------------------------------------------ fast offline API
def is_bad_ip(ip):
    """Names of blocklists containing ip (fast, offline). Tor is NOT included (use is_tor)."""
    pi = _parse_ip(ip)
    if not pi: return []
    v, n, a = pi
    if _is_private(a): return []
    out = []
    for name, s in (_ip4 if v == 4 else _ip6).items():
        if n in s: out.append(name)
    for name, rr in (_cidr4 if v == 4 else _cidr6).items():
        if _in_ranges(rr, n): out.append(name)
    return out


def is_tor(ip):
    pi = _parse_ip(ip)
    return bool(pi) and str(pi[2]) in _tor


def _norm_domain(d):
    d = str(d or "").strip().lower()
    if "://" in d or "/" in d: d = _host_of(d) or ""
    d = d.split(":")[0].rstrip(".")
    try:
        if any(ord(ch) > 127 for ch in d): d = d.encode("idna").decode("ascii")
    except Exception:
        pass
    return d


def _match_domain(d):
    """-> {feed: matched_name} for d and its parent domains (stops before the TLD)."""
    d = _norm_domain(d)
    if not d or "." not in d: return {}
    labels = d.split(".")
    cands = [".".join(labels[i:]) for i in range(len(labels) - 1)]
    out = {}
    for name, s in _domains.items():
        for c in cands:
            if c in s:
                out[name] = c; break
    return out


def is_bad_domain(domain):
    try: return list(_match_domain(domain).keys())
    except Exception: return []


def is_bad_url(url):
    out = []
    u = str(url or "").strip()
    for name, s in _urls.items():
        if u in s or u.rstrip("/") in s or (u + "/") in s: out.append(name)
    for name in is_bad_domain(_host_of(u) or ""):
        if name not in out: out.append(name)
    pi = _parse_ip(_host_of(u) or "")
    if pi:
        out += [n for n in is_bad_ip(str(pi[2])) if n not in out]
    return out


def country(ip):
    pi = _parse_ip(ip)
    if not pi or not _cc["loaded"] or _is_private(pi[2]): return None
    v, n, _ = pi
    if v == 4: s, e, c = _cc["v4s"], _cc["v4e"], _cc["v4c"]
    else: s, e, c = _cc["v6s"], _cc["v6e"], _cc["v6c"]; n >>= 64
    i = bisect.bisect_right(s, n) - 1
    if i >= 0 and n <= e[i]: return _cc["codes"][c[i]]
    return None


def _score(lists, tor=False):
    if not lists: return 25 if tor else 0
    w = sorted((WEIGHT.get(x, 50) for x in lists), reverse=True)
    sc = w[0] + 5 * (len(w) - 1) + (10 if tor else 0)
    return max(0, min(100, sc))


# ------------------------------------------------------------------ on-demand lookups
def _rdns(ip, info=None):
    """PTR name or None. Sets info['contacted']=True only when a real resolver query was sent."""
    hit = _mc_get(("rdns", ip), RDNS_TTL)
    if hit is not None: return hit or None
    try:
        cached = db.kv_get("intel_rdns", ip, max_age=RDNS_TTL)
        if cached is not None:
            _mc_set(("rdns", ip), cached.get("name") or ""); return cached.get("name")
    except Exception:
        pass
    name = None
    if info is not None: info["contacted"] = True
    try:
        name = _pool.submit(lambda: socket.gethostbyaddr(ip)[0]).result(timeout=2)
    except Exception:
        name = None
    _mc_set(("rdns", ip), name or "")
    try: db.kv_set("intel_rdns", ip, {"name": name})
    except Exception: pass
    return name


FCRDNS_MAX = 20          # at most this many forward-confirm queries per minute (attacker PTRs can't flood the resolver)
_fc_window = [0.0, 0]
_fc_lock = threading.Lock()


def _fcrdns(ip, name, info=None):
    """Forward-confirmed reverse DNS: True only if `name` (a PTR answer) resolves back to exactly `ip`.
    The PTR record is controlled by whoever owns the IP, so a PTR name alone proves nothing; the forward zone of the
    claimed domain must also point at the IP. Cached (memory + kv 'intel_fcrdns', RDNS_TTL) per (ip, name), rate
    capped at FCRDNS_MAX/min, 2 s timeout (timeouts and the rate cap are not cached). Sets info['contacted']=True only when a real query was sent.
    Returns False on any doubt (timeout, invalid name, rate cap, error)."""
    name = str(name or "").strip().rstrip(".").lower()
    if not name or len(name) > 253 or not DOMAIN_RE.match(name): return False
    key = ("fcrdns", ip, name)
    hit = _mc_get(key, RDNS_TTL)
    if hit is not None: return hit
    try:
        cached = db.kv_get("intel_fcrdns", ip, max_age=RDNS_TTL)
        if cached is not None and cached.get("name") == name:
            _mc_set(key, bool(cached.get("ok"))); return bool(cached.get("ok"))
    except Exception:
        pass
    now = time.time()
    with _fc_lock:
        if now - _fc_window[0] >= 60: _fc_window[0], _fc_window[1] = now, 0
        if _fc_window[1] >= FCRDNS_MAX: return False          # not cached: retried after the window
        _fc_window[1] += 1
    if info is not None: info["contacted"] = True
    want = ipaddress.ip_address(ip)
    try:
        res = _pool.submit(lambda: socket.getaddrinfo(name, None, 0, socket.SOCK_STREAM)).result(timeout=2)
        addrs = set()
        for r in res:
            try: addrs.add(ipaddress.ip_address(str(r[4][0]).split("%")[0]))
            except ValueError: continue
        ok = want in addrs
    except concurrent.futures.TimeoutError:
        return False                                             # transient: don't cache, retry next time
    except Exception:
        ok = False                                               # NXDOMAIN / resolver error: cached negative
    _mc_set(key, ok)
    try: db.kv_set("intel_fcrdns", ip, {"name": name, "ok": ok})
    except Exception: pass
    return ok


def cached_asn(ip):
    """ASN/org from earlier (user-approved) online lookups, memory or kv cache only: never sends anything."""
    pi = _parse_ip(ip)
    if not pi: return {}
    key = ("asn", str(pi[2]))
    hit = _mc_get(key, ONLINE_TTL)
    if hit is not None and not hit.get("error"): return hit
    try: return db.kv_get("intel_asn", str(pi[2]), max_age=ONLINE_TTL) or {}
    except Exception: return {}


def _resolver():
    import dns.resolver
    r = dns.resolver.Resolver(); r.lifetime = 3; r.timeout = 2
    return r


def _asn(a, info=None):
    """Team Cymru IP->ASN via DNS TXT. Leaks the IP to Cymru; caller must check online_lookups.
    Sets info['contacted']=True only when a real query was sent (not for cache hits)."""
    key = ("asn", str(a))
    hit = _mc_get(key, ONLINE_TTL)
    if hit is not None: return hit
    try:
        cached = db.kv_get("intel_asn", str(a), max_age=ONLINE_TTL)
        if cached is not None: _mc_set(key, cached); return cached
    except Exception:
        pass
    res = {"asn": None, "org": None, "prefix": None, "cc": None}
    if info is not None: info["contacted"] = True
    try:
        r = _resolver()
        if a.version == 4:
            q = ".".join(reversed(str(a).split("."))) + ".origin.asn.cymru.com"
        else:
            q = ".".join(reversed(a.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"
        txt = "".join(s.decode() for s in r.resolve(q, "TXT")[0].strings)
        f = [x.strip() for x in txt.split("|")]
        asn = f[0].split()[0]
        res.update(asn=f"AS{asn}", prefix=f[1] if len(f) > 1 else None, cc=f[2] if len(f) > 2 else None)
        try:
            t2 = "".join(s.decode() for s in r.resolve(f"AS{asn}.asn.cymru.com", "TXT")[0].strings)
            res["org"] = t2.split("|")[-1].strip()
        except Exception:
            pass
    except Exception as e:
        res["error"] = str(e)[:120]
    _mc_set(key, res)
    try:
        if not res.get("error"): db.kv_set("intel_asn", str(a), res)
    except Exception:
        pass
    return res


def _http_json(url, headers, params=None, timeout=10):
    if params: url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(4 << 20).decode("utf-8", "replace"))


def _online_cached(ns_key, fn, info=None):
    try:
        c = db.kv_get("intel_online", ns_key, max_age=ONLINE_TTL)
        if c is not None: return c
    except Exception:
        pass
    if info is not None: info["contacted"] = True
    try:
        v = fn()
    except urllib.error.HTTPError as e:
        return {"error": f"HTTP {e.code}"}
    except Exception as e:
        return {"error": str(e)[:160]}
    try: db.kv_set("intel_online", ns_key, v)
    except Exception: pass
    return v


def _keys():
    k = config.get("api_keys") or {}
    return k if isinstance(k, dict) else {}


def _abuseipdb(ip, key, info=None):
    def f():
        j = _http_json("https://api.abuseipdb.com/api/v2/check", {"Key": key},
                       {"ipAddress": ip, "maxAgeInDays": 90})["data"]
        return {k: j.get(k) for k in ("abuseConfidenceScore", "totalReports", "numDistinctUsers", "lastReportedAt",
                                      "countryCode", "isp", "domain", "usageType", "isTor", "isWhitelisted")}
    return _online_cached(f"abuseipdb:{ip}", f, info)


def _vt(kind, value, key, info=None):
    def f():
        path = "ip_addresses" if kind == "ip" else "domains"
        a = _http_json(f"https://www.virustotal.com/api/v3/{path}/{urllib.parse.quote(value)}", {"x-apikey": key})
        a = a.get("data", {}).get("attributes", {})
        out = {"last_analysis_stats": a.get("last_analysis_stats"), "reputation": a.get("reputation"),
               "tags": a.get("tags"), "link": f"https://www.virustotal.com/gui/{'ip-address' if kind == 'ip' else 'domain'}/{value}"}
        for k in ("as_owner", "asn", "country", "network", "registrar", "creation_date", "categories"):
            if k in a: out[k] = a[k]
        return out
    return _online_cached(f"vt:{kind}:{value}", f, info)


def _vt_score(v):
    st = (v or {}).get("last_analysis_stats") or {}
    m, s = st.get("malicious", 0) or 0, st.get("suspicious", 0) or 0
    return min(100, m * 15 + s * 5)


def lookup_ip(ip: str, online: bool = False, rdns: bool = True) -> dict:
    pi = _parse_ip(ip)
    out = {"ip": str(ip), "is_private": False, "rdns": None, "asn": None, "org": None, "country": None,
           "blocklists": [], "score": 0, "tags": [], "sources": {}}
    if not pi:
        out["tags"].append("invalid"); out["error"] = "invalid ip"; return out
    v, n, a = pi
    ip = out["ip"] = str(a)
    priv = _is_private(a)
    out["is_private"] = priv
    if priv:
        out["tags"].append("loopback" if a.is_loopback else "private")
    contacted = out["sources"]["contacted"] = []
    if rdns and not priv:
        ri = {}
        out["rdns"] = _rdns(ip, ri)
        if ri.get("contacted"): contacted.append("system resolver: PTR query for this IP (reaches its reverse-DNS zone)")
        if out["rdns"]:
            fi = {}
            out["rdns_verified"] = _fcrdns(ip, out["rdns"], fi)
            if fi.get("contacted"):
                contacted.append("system resolver: forward lookup of the PTR name (reaches that domain's DNS)")
    elif rdns:
        ri = {}
        out["rdns"] = _rdns(ip, ri)   # private/loopback: answered by the local resolver (may forward upstream)
        if ri.get("contacted"): contacted.append("system resolver: PTR query for this private IP (local resolver)")
    out["country"] = country(ip)
    if not priv and not (online and config.get("online_lookups")):
        ca = cached_asn(a)                  # offline: reuse an earlier approved ASN lookup, no new query
        if ca.get("org") or ca.get("asn"):
            out["asn"], out["org"] = ca.get("asn"), ca.get("org"); out["sources"]["asn_cache"] = True
    out["blocklists"] = is_bad_ip(ip)
    tor = is_tor(ip)
    if tor: out["tags"].append("tor")
    if out["rdns"]:
        for rx, tag in CLOUD_RE:
            if rx.search(out["rdns"]) and tag not in out["tags"]: out["tags"].append(tag); break
    out["sources"]["blocklists"] = {b: FEED_BY_NAME[b][4] for b in out["blocklists"]}
    score = 0 if priv else _score(out["blocklists"], tor)
    if not priv and online and config.get("online_lookups"):
        ci = {}
        asn = _asn(a, ci)
        if ci.get("contacted"): contacted.append("Team Cymru (ASN via DNS)")
        out["asn"], out["org"] = asn.get("asn"), asn.get("org")
        out["sources"]["cymru"] = asn
        keys = _keys()
        if keys.get("abuseipdb"):
            ci = {}
            ab = _abuseipdb(ip, keys["abuseipdb"], ci); out["sources"]["abuseipdb"] = ab
            if ci.get("contacted"): contacted.append("AbuseIPDB")
            score = max(score, int(ab.get("abuseConfidenceScore") or 0))
            if ab.get("isTor") and "tor" not in out["tags"]: out["tags"].append("tor")
        if keys.get("virustotal"):
            ci = {}
            vt = _vt("ip", ip, keys["virustotal"], ci); out["sources"]["virustotal"] = vt
            if ci.get("contacted"): contacted.append("VirusTotal")
            score = max(score, _vt_score(vt))
            if not out["org"] and vt.get("as_owner"): out["org"] = vt["as_owner"]
            if not out["asn"] and vt.get("asn"): out["asn"] = f"AS{vt['asn']}"
    elif online and not priv:
        out["sources"]["note"] = "online lookups disabled in settings"
    out["score"] = score
    if score >= 70: out["tags"].append("malicious")
    elif score >= 40: out["tags"].append("suspicious")
    return out


def lookup_domain(domain: str, online: bool = False) -> dict:
    d = _norm_domain(domain)
    out = {"domain": d, "blocklists": [], "score": 0, "tags": [], "sources": {"contacted": []}, "matched": {}}
    if not d or not DOMAIN_RE.match(d):
        out["tags"].append("invalid"); out["error"] = "invalid domain"; return out
    m = _match_domain(d)
    out["matched"] = m
    out["blocklists"] = list(m.keys())
    out["sources"]["blocklists"] = {b: FEED_BY_NAME[b][4] for b in m}
    score = _score(out["blocklists"])
    for b in m:
        t = "phishing" if b in ("openphish", "certpl_phish") else "malware"
        if t not in out["tags"]: out["tags"].append(t)
    if d.endswith(".onion"): out["tags"].append("onion")
    if d.startswith("xn--") or ".xn--" in d: out["tags"].append("punycode")
    if online and config.get("online_lookups"):
        key = _keys().get("virustotal")
        if key:
            ci = {}
            vt = _vt("domain", d, key, ci); out["sources"]["virustotal"] = vt
            if ci.get("contacted"): out["sources"]["contacted"].append("VirusTotal")
            score = max(score, _vt_score(vt))
    elif online:
        out["sources"]["note"] = "online lookups disabled in settings"
    out["score"] = score
    if score >= 70: out["tags"].append("malicious")
    elif score >= 40: out["tags"].append("suspicious")
    return out


# ------------------------------------------------------------------ lifecycle
def _initial_load():
    for name, *_ in FEEDS: _load_feed(name)
    try: _load_country()
    except Exception as e: log.exception("load country db"); registry.health.set("intel.country", False, str(e))


def refresh(force=False):
    if _refreshing.is_set(): return False
    _refreshing.set()

    def run():
        try:
            _refresh_feeds(force)
            try:
                if _download_country(force=False) or not _cc["loaded"]: _load_country()
            except Exception as e:
                log.warning("%s", e)
                if not _cc["loaded"]:
                    try: _load_country()
                    except Exception: pass
            registry.health.set("intel.reputation", True, _detail())
        except Exception as e:
            log.exception("intel refresh"); registry.health.set("intel.reputation", False, f"refresh error: {e}")
        finally:
            _refreshing.clear()
    threading.Thread(target=run, name="intel-refresh", daemon=True).start()
    return True


def _loop():
    try: _initial_load()
    except Exception: log.exception("intel initial load")
    while True:
        try:   # everything (incl. config reads: a hand-edited bad config.json raises) stays inside the try
            if downloads_allowed():          # OFF by default: owner forbids downloads without permission
                refresh()
            registry.health.set("intel.reputation", True, _detail())
        except Exception as e:
            log.exception("intel loop")
            try: registry.health.set("intel.reputation", False, f"intel loop error: {e}")
            except Exception: pass
        time.sleep(3600)


def start():
    global _started
    if _started: return
    _started = True
    threading.Thread(target=_loop, name="intel", daemon=True).start()


def _age_str(sec):
    sec = max(0, int(sec))
    if sec < 3600: return f"{sec // 60}m"
    if sec < 2 * 86400: return f"{sec // 3600}h"
    return f"{sec // 86400}d"


def _feed_ages(now=None):
    """(newest_age_s, oldest_age_s) over loaded feeds, or (None, None) when nothing is cached."""
    now = time.time() if now is None else now
    ts = [s["last_updated"] for s in list(_feed_state.values()) if s.get("ok") and s.get("last_updated")]
    if not ts: return None, None
    return now - max(ts), now - min(ts)


def _detail():
    """Health detail used by status(), the hourly heartbeat and refresh: always states feed mode and feed age."""
    states = list(_feed_state.values())
    ok = [s for s in states if s.get("ok")]
    tot = sum(s.get("entries", 0) for s in states)
    base = (f"{len(ok)}/{len(FEEDS)} feeds, {tot:,} indicators; country db "
            f"{'loaded (%d ranges)' % (len(_cc['v4s']) + len(_cc['v6s'])) if _cc['loaded'] else 'not loaded'}")
    newest, oldest = _feed_ages()
    if newest is None: age = "no cached feed data"
    else:
        age = f"feed age: newest {_age_str(newest)}, oldest {_age_str(oldest)}"
        if newest > STALE_AFTER: age += " (STALE: all feeds older than %dd)" % (STALE_AFTER // 86400)
        elif oldest > STALE_AFTER: age += " (some feeds stale)"
    mode = "feed updates on" if downloads_allowed() else "offline: feed updates disabled"
    return f"{base}; {age} ({mode})"


def status():
    ok = sum(1 for s in _feed_state.values() if s.get("ok"))
    newest, oldest = _feed_ages()
    return {"ok": ok > 0 or _refreshing.is_set(), "detail": ("refreshing… " if _refreshing.is_set() else "") + _detail(),
            "feeds_loaded": ok, "feeds_total": len(FEEDS), "country_db": _cc["loaded"],
            "feed_updates": downloads_allowed(), "feed_age_newest": newest, "feed_age_oldest": oldest,
            "stale": newest is not None and newest > STALE_AFTER}


def feeds_info():
    out = []
    for name, kind, _url, w, desc in FEEDS:
        st = _feed_state.get(name, {})
        prov, url = _cached_provenance(name)
        nurl, _h, nprov = _feed_source(name)
        out.append({"name": name, "kind": kind, "description": desc, "url": url, "weight": w,
                    "provenance": prov, "next_source": {"url": nurl, "provenance": nprov},
                    "entries": st.get("entries", 0), "last_updated": st.get("last_updated"),
                    "ok": bool(st.get("ok")), "error": st.get("error")})
    return {"feeds": out, "refreshing": _refreshing.is_set(), "feed_updates": downloads_allowed(),
            "country_db": {"loaded": _cc["loaded"], "ranges": len(_cc["v4s"]) + len(_cc["v6s"]),
                           "file": _cc["file"], "last_updated": _cc["ts"],
                           "attribution": "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"}}


# ------------------------------------------------------------------ HTTP
try:
    from flask import Blueprint, jsonify, request
    bp = Blueprint("intel", __name__)

    def _online_arg():
        return request.args.get("online") in ("1", "true", "yes")

    @bp.before_request
    def _same_origin_only():
        """GET /ip and /domain have side effects (PTR query, cache write, paid API calls): refuse cross-site callers
        such as <img src=http://127.0.0.1:7777/api/intel/ip/...> from another website."""
        sfs = (request.headers.get("Sec-Fetch-Site") or "").lower()
        if sfs in ("cross-site", "same-site"):
            return jsonify(error="cross-site request refused"), 403
        for h in ("Origin", "Referer"):
            v = request.headers.get(h)
            if v and v != "null":
                try: netloc = urllib.parse.urlsplit(v).netloc.lower()
                except Exception: netloc = "?"
                if netloc != (request.host or "").lower():
                    return jsonify(error="foreign origin refused"), 403
            elif v == "null":
                return jsonify(error="opaque origin refused"), 403

    @bp.get("/ip/<path:ip>")
    def http_ip(ip):
        if not _parse_ip(ip): return jsonify(error="invalid ip"), 400
        return jsonify(lookup_ip(ip, online=_online_arg(), rdns=request.args.get("rdns") not in ("0", "false", "no")))

    @bp.get("/domain/<path:domain>")
    def http_domain(domain):
        r = lookup_domain(domain, online=_online_arg())
        if r.get("error"): return jsonify(r), 400
        return jsonify(r)

    @bp.post("/bulk")
    def http_bulk():
        j = request.get_json(force=True, silent=True) or {}
        ips = [str(x) for x in (j.get("ips") or [])][:500]
        doms = [str(x) for x in (j.get("domains") or [])][:500]
        return jsonify(ips={i: {"blocklists": is_bad_ip(i), "country": country(i), "tor": is_tor(i)} for i in ips},
                       domains={d: {"blocklists": is_bad_domain(d)} for d in doms})

    @bp.get("/feeds")
    def http_feeds():
        return jsonify(feeds_info())

    @bp.post("/feeds/refresh")
    def http_refresh():
        if not config.get("feed_updates"):
            return jsonify(started=False, refreshing=False,
                           error="Feed downloads are disabled (offline mode). Set feed_updates=true in data/config.json to allow."), 403
        return jsonify(started=refresh(force=True), refreshing=True)
except ImportError:  # flask missing: python API still usable
    bp = None
    del bp
