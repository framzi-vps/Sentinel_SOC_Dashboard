"""Bot / background-noise filter.

Public API (pure-ish, fast, never raises):
  classify(event: dict, count=True) -> (is_noise: bool, reason: str)   (count=False: don't update stats())
      Collectors call this before db.insert_event(...) and pass is_noise=<result[0]>; put the reason in
      data["noise_reason"] if you like.  `event` may be a full event dict or the kwargs you are about to
      pass to insert_event (kind, direction, src_ip, dst_ip, dst_port, process, domain, user, data...).
  Rules, in order:
    1. Blocklisted entities are NEVER noise (event data.blocklists non-empty, or intel.reputation.is_bad_ip /
       is_bad_domain hits) -> (False, "blocklisted:...").
    2. User allowlist (patterns stored in kv ns='botfilter' key='allow') -> noise "allowlist:<pattern>".
       Pattern forms: CIDR ("10.0.0.0/8"), IP, glob on domain/IP ("*.example.com"), "proc:<glob>" (process name),
       "port:<n>" (remote port).
    3. Built-in lists below: loopback/link-local/multicast/broadcast traffic, discovery protocols
       (mDNS/SSDP/LLMNR/NetBIOS/DHCP), NTP, known background daemons, CDN/telemetry/mirror/connectivity-check
       domains, ad/tracker domains, PTR/arpa DNS, local names (.local/.lan), cron/systemd-user sessions,
       known internet scanners (ASN org name, or forward-confirmed rDNS in an exact scanner domain).
       Background daemons are trusted only when data.exe is a root-owned binary in a system dir (or the exe is
       unreadable because the process belongs to another user) AND the remote port is one the daemon uses;
       a daemon name running from anywhere else is never noise ("daemon name from untrusted path").
       exe unknown: trusted only if data.exe_unreadable is True AND the user is a system account (uid < 1000, not
       nobody; the daemon's dedicated account where known, DAEMON_USERS). A ' (deleted)' exe whose path now holds a
       trusted root-owned binary (data.exe_replaced, i.e. upgraded, restart pending) is judged by that path.
       Multi-tenant hosting (cloudfront.net, storage.googleapis.com, github.io, ...) is noise "multi-tenant host",
       but detectors.rules still runs DGA/phishing/tunnel heuristics on it (is_multi_tenant(domain)).
  get_allowlist() -> list[str]; add_allow(pattern) -> list; remove_allow(pattern) -> list
  validate_allow(pattern) raises ValueError for match-all / over-broad patterns ('*', '0.0.0.0/0', CIDR shorter
  than /16 (v4) or /48 (v6), 'proc:*', 'port:443', '*.com', '*.cloudfront.net', mid-pattern wildcards).
  count_matches(pattern) -> number of non-noise events in the last 24h the pattern would hide.
  stats() -> {"total": n, "noise": n, "by_reason": {reason: n}, "scanners": {src_ip: n}}

HTTP endpoints for the allowlist are served by detectors.rules (blueprint "detect"):
  GET/POST/DELETE /api/detect/allowlist, GET /api/detect/noise (stats()).
"""
import fnmatch, ipaddress, logging, threading, time
from collections import Counter

log = logging.getLogger("botfilter")

# ----------------------------------------------------------------------------- data-driven lists
NOISE_PORTS = {            # remote/local port -> reason
    5353: "mDNS", 1900: "SSDP", 5355: "LLMNR", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
    123: "NTP", 67: "DHCP", 68: "DHCP", 546: "DHCPv6", 547: "DHCPv6", 3702: "WS-Discovery",
    5683: "CoAP discovery", 10001: "Ubiquiti discovery",
}
# background process -> set of expected remote ports (None = any port)
BACKGROUND_PROCS = {
    "systemd-resolved": {53, 853, 5353, 5355}, "systemd-resolve": {53, 853, 5353, 5355},
    "systemd-timesyncd": {123}, "chronyd": {123}, "ntpd": {123},
    "networkmanager": {53, 67, 68, 80, 443, 853}, "nm-dispatcher": {53, 80, 443}, "dhclient": {67, 68}, "dnsmasq": {53, 67},
    "avahi-daemon": {5353}, "cups-browsed": {631, 5353}, "cupsd": {631},
    "snapd": {80, 443}, "snap-store": {80, 443}, "apt": {80, 443}, "apt-get": {80, 443}, "http": {80, 443},
    "https": {80, 443}, "packagekitd": {80, 443}, "unattended-upgr": {80, 443}, "unattended-upgrade": {80, 443},
    "fwupd": {80, 443}, "fwupdmgr": {80, 443}, "update-notifier": {80, 443}, "mintupdate": {80, 443},
    "mintupdate-launcher": {80, 443}, "mintreport": {80, 443}, "ubuntu-advantage": {80, 443},
    "ubuntu-report": {80, 443}, "gnome-software": {80, 443}, "geoclue": {80, 443}, "flatpak": {80, 443},
    "nordvpnd": {443, 1194, 51820, 80}, "nordvpn": {443, 1194, 51820, 80}, "openvpn": {1194, 1195, 443},
    "wireguard": {51820}, "tailscaled": {41641, 3478, 443, 80}, "kdeconnectd": set(range(1714, 1765)),
    "gsd-sharing": {5353}, "colord": {80, 443},
}
# Background-daemon trust is anchored on the executable, never on the (attacker-settable) process name:
# the exe must live in one of these root-owned system dirs, be owned by root and not group/world-writable.
TRUSTED_EXE_DIRS = ("/usr/sbin/", "/usr/bin/", "/usr/lib/", "/usr/libexec/", "/usr/local/sbin/", "/sbin/", "/bin/",
                    "/lib/", "/snap/", "/opt/nordvpn/")
# user-writable locations: a daemon-named process running from here is masquerading (never noise)
USER_WRITABLE_PREFIXES = ("/home/", "/root/", "/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/")
# domain suffixes (match exact or *.suffix)
NOISE_DOMAIN_SUFFIXES = {
    # browser / OS telemetry, CDNs
    "mozilla.net": "browser telemetry", "mozilla.org": "browser telemetry", "mozilla.com": "browser telemetry",
    "firefox.com": "browser telemetry", "mozaws.net": "browser telemetry", "mozgcp.net": "browser telemetry",
    # Google first-party API/CDN hostnames only (storage.googleapis.com etc. are customer content: see MULTI_TENANT)
    "www.googleapis.com": "google api", "update.googleapis.com": "google update", "safebrowsing.googleapis.com": "google api",
    "content-autofill.googleapis.com": "google api", "optimizationguide-pa.googleapis.com": "google api",
    "android.googleapis.com": "google api", "fcm.googleapis.com": "google push", "mtalk.google.com": "google push",
    "clients.google.com": "google api", "clients1.google.com": "google api", "clients2.google.com": "google api",
    "clients4.google.com": "google api", "accounts.google.com": "google accounts", "fonts.googleapis.com": "google cdn",
    "ajax.googleapis.com": "google cdn", "gstatic.com": "google cdn", "gvt1.com": "google cdn", "gvt2.com": "google cdn",
    "1e100.net": "google cdn", "googlevideo.com": "google cdn",
    "fastlylb.net": "cdn", "cloudflare.com": "cdn", "cloudflare-dns.com": "dns-over-https", "msedge.net": "cdn",
    # distro mirrors / updates
    "ubuntu.com": "distro mirror", "canonical.com": "distro mirror", "launchpad.net": "distro mirror",
    "launchpadcontent.net": "distro mirror", "snapcraft.io": "snap store", "snapcraftcontent.com": "snap store",
    "linuxmint.com": "distro mirror", "debian.org": "distro mirror", "flathub.org": "flatpak",
    "fwupd.org": "firmware updates",
    # connectivity checks / time
    "connectivity-check.ubuntu.com": "connectivity check", "nmcheck.gnome.org": "connectivity check",
    "detectportal.firefox.com": "connectivity check", "connectivitycheck.gstatic.com": "connectivity check",
    "ntp.org": "NTP", "ntp.ubuntu.com": "NTP", "time.google.com": "NTP",
    # VPN
    "nordvpn.com": "vpn", "nordcdn.com": "vpn", "nordvpn.net": "vpn",
    # Akamai / Fastly infrastructure (suffix match only: a substring match would let "akamai-login.xyz" hide as noise)
    "akamai.net": "cdn", "akamaiedge.net": "cdn", "akadns.net": "cdn",
    "akamaitechnologies.com": "cdn", "akamaitech.net": "cdn", "akamai.com": "cdn", "akam.net": "cdn",
    "fastly.com": "cdn", "fastly-edge.com": "cdn", "fastly-insights.com": "cdn",
}
# Multi-tenant hosting: the suffix proves who runs the infrastructure, not who controls the content. Lookups are
# still marked noise (they are constant background) with reason "multi-tenant host", but detectors.rules keeps
# running its DGA / phishing / tunnelling heuristics on them (see is_multi_tenant()).
MULTI_TENANT_SUFFIXES = {
    "cloudfront.net", "googleapis.com", "googleusercontent.com", "appspot.com", "firebaseapp.com", "web.app",
    "firebasestorage.app", "azureedge.net", "azurefd.net", "azurewebsites.net", "blob.core.windows.net",
    "windows.net", "jsdelivr.net", "fastly.net", "global.ssl.fastly.net", "edgekey.net", "edgesuite.net",
    "akamaihd.net", "akamaized.net", "amazonaws.com", "s3.amazonaws.com", "r2.dev", "r2.cloudflarestorage.com",
    "workers.dev", "pages.dev", "trycloudflare.com", "github.io", "githubusercontent.com", "gitlab.io",
    "herokuapp.com", "netlify.app", "vercel.app", "onrender.com", "fly.dev", "glitch.me", "ngrok.io", "ngrok-free.app",
    "ngrok.app", "digitaloceanspaces.com", "ondigitalocean.app", "b-cdn.net", "wixsite.com", "weebly.com",
    "blogspot.com", "myshopify.com", "webflow.io", "framer.app", "replit.app", "repl.co", "surge.sh",
    "duckdns.org", "no-ip.org", "ddns.net", "translate.goog", "dropboxusercontent.com", "discordapp.com",
}
NOISE_DOMAIN_SUBSTRINGS = {}   # kept for API compatibility; substring matching was attacker-controllable
AD_TRACKER_SUFFIXES = {
    "doubleclick.net", "googlesyndication.com", "google-analytics.com", "googletagmanager.com",
    "googletagservices.com", "googleadservices.com", "adservice.google.com", "app-measurement.com",
    "scorecardresearch.com", "adnxs.com", "criteo.com", "criteo.net", "taboola.com", "outbrain.com",
    "hotjar.com", "mixpanel.com", "segment.io", "segment.com", "amplitude.com", "branch.io",
    "facebook.net", "ads-twitter.com", "ads.linkedin.com", "bat.bing.com", "quantserve.com",
    "rubiconproject.com", "pubmatic.com", "casalemedia.com", "moatads.com", "demdex.net", "omtrdc.net",
    "newrelic.com", "nr-data.net", "sentry.io", "adsrvr.org", "yieldmo.com", "openx.net",
}
LOCAL_NAME_SUFFIXES = (".local", ".lan", ".home", ".localdomain", ".internal", ".home.arpa")
# Internet background scanners. The PTR record is controlled by whoever owns the IP, so an rDNS name is only
# trusted when it ends in one of these exact domains AND the enrichment marked it forward-confirmed
# (data.rdns_verified / data.fcrdns true). The ASN org name (from the registry, not settable by the scanner host)
# is matched against SCANNER_ORGS.
SCANNER_DOMAINS = (
    "shodan.io", "censys-scanner.com", "censys.io", "shadowserver.org", "binaryedge.ninja", "stretchoid.com",
    "internet-measurement.com", "recyber.net", "onyphe.net", "criminalip.com", "leakix.net", "sonar.rapid7.com",
    "alphastrike.io", "internettl.org", "netsystemsresearch.com", "security.ipip.net", "bitsight.net",
    "scan.paloaltonetworks.com", "expanse.co", "quadmetrics.com", "intrinsec.com",
)
SCANNER_ORGS = ("censys", "shodan", "shadowserver", "binaryedge", "stretchoid", "onyphe", "leakix", "alpha strike",
                "internet measurement", "palo alto networks", "recyber", "bitsight", "criminal ip")
SCANNER_PATTERNS = SCANNER_DOMAINS        # backwards-compatible name
QUIET_SESSION_SERVICES = {"cron", "crond", "systemd-user", "atd", "gdm-launch-environment", "lightdm-greeter",
                          "sddm-greeter", "anacron"}
QUIET_USERS = {"gdm", "lightdm", "sddm", "_apt", "systemd-timesync", "systemd-network", "systemd-resolve",
               "nobody", "colord", "geoclue", "avahi", "rtkit", "whoopsie", "kernoops"}
SUSPICIOUS_EXE_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/")
NETWORK_KINDS = {"conn_new", "conn_closed", "conn_listen", "syn_in", "packet", "flow"}
SESSION_KINDS = {"session_open", "session_close"}

# ----------------------------------------------------------------------------- state
_lock = threading.Lock()
_stats = Counter()
_reasons = Counter()
_scanners = Counter()
_allow = {"list": [], "ts": 0.0}
_ALLOW_TTL = 30.0
MAX_SCANNERS = 5000


def _ip(s):
    try:
        return ipaddress.ip_address(str(s).split("%")[0]) if s else None
    except ValueError:
        return None


def _special(ip):
    """Return reason if ip is loopback/link-local/multicast/broadcast/unspecified, else ''."""
    if ip is None: return ""
    if ip.is_loopback: return "loopback"
    if ip.is_multicast: return "multicast"
    if ip.is_link_local: return "link-local"
    if ip.version == 4 and (str(ip) == "255.255.255.255" or (ip.is_private and str(ip).endswith(".255"))): return "broadcast"
    if ip.is_unspecified: return ""
    return ""


def _domain_match(dom, suffix):
    return dom == suffix or dom.endswith("." + suffix)


_exe_cache = {}
_EXE_TTL = 300.0


def trusted_exe(exe):
    """True if exe is a root-owned, non-writable binary in a system directory (cached 5 min)."""
    exe = str(exe or "")
    if not exe or not exe.startswith(TRUSTED_EXE_DIRS) or exe.endswith("(deleted)") or "/../" in exe: return False
    now = time.time()
    c = _exe_cache.get(exe)
    if c and now - c[0] < _EXE_TTL: return c[1]
    try:
        import os
        st = os.stat(exe)
        ok = st.st_uid == 0 and not (st.st_mode & 0o022)
        if ok:
            d = os.stat(os.path.dirname(exe))
            ok = d.st_uid == 0 and not (d.st_mode & 0o002)
    except OSError:
        ok = False
    if len(_exe_cache) > 2000: _exe_cache.clear()
    _exe_cache[exe] = (now, ok)
    return ok


DELETED_SUFFIX = " (deleted)"
SYS_UID_MAX = 999            # Debian/Ubuntu/Mint: system accounts are uid < 1000 (65534 'nobody' is NOT trusted)
# daemons with a well-known dedicated account: an unreadable exe is only trusted when running as one of these
DAEMON_USERS = {
    "avahi-daemon": {"avahi"}, "systemd-resolved": {"systemd-resolve"}, "systemd-resolve": {"systemd-resolve"},
    "systemd-timesyncd": {"systemd-timesync"}, "chronyd": {"_chrony", "chrony", "root"}, "ntpd": {"ntp", "root"},
    "colord": {"colord"}, "geoclue": {"geoclue"}, "dnsmasq": {"dnsmasq", "root"}, "cups-browsed": {"root", "cups-browsed"},
    "cupsd": {"root"}, "nordvpnd": {"root"}, "networkmanager": {"root"}, "snapd": {"root"}, "packagekitd": {"root"},
    "fwupd": {"root"}, "tailscaled": {"root"}, "openvpn": {"root", "openvpn", "nobody"}, "dhclient": {"root"},
}


def exe_upgraded(data):
    """True if data.exe is ' (deleted)' only because a package upgrade replaced it: the collector saw a root-owned,
    non-writable file at the original path (data.exe_replaced) AND that path is a trusted system binary now.
    A deleted implant (in /tmp, /home, ... or not replaced by a trusted file) is never 'upgraded'."""
    if not isinstance(data, dict): return False
    exe = str(data.get("exe") or "")
    if not exe.endswith(DELETED_SUFFIX) or data.get("exe_replaced") is not True: return False
    base = exe[:-len(DELETED_SUFFIX)]
    if base.startswith(USER_WRITABLE_PREFIXES) or base.startswith(SUSPICIOUS_EXE_PREFIXES): return False
    return trusted_exe(base)


def effective_exe(data):
    """exe path for trust decisions: the original path for an upgraded binary, else data.exe as-is."""
    exe = str((data or {}).get("exe") or "") if isinstance(data, dict) else ""
    return exe[:-len(DELETED_SUFFIX)] if exe_upgraded(data) else exe


def _system_account(user, proc=None):
    """True if `user` is a local system account (uid <= SYS_UID_MAX, not nobody) and, for daemons with a dedicated
    account, one of that daemon's expected users."""
    if not user: return False
    exp = DAEMON_USERS.get(proc or "")
    if exp is not None: return str(user) in exp
    try:
        import pwd
        uid = pwd.getpwnam(str(user)).pw_uid
    except (KeyError, ImportError, TypeError):
        return False
    return 0 <= uid <= SYS_UID_MAX


def _foreign_process(ev, proc=None):
    """exe unknown: only trusted when the collector explicitly reports the exe link as unreadable (a process of
    another user) AND that user is a system account (expected daemon user where known). A missing exe for any other
    reason, an unknown user, or a non-system account is not trusted."""
    data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    if data.get("exe_unreadable") is not True or not ev.get("process"): return False
    try:
        import getpass
        if ev.get("user") == getpass.getuser(): return False      # our own processes always have a readable exe
    except Exception:
        pass
    return _system_account(ev.get("user"), proc)


def daemon_trust(ev, proc, data):
    """-> 'trusted' | 'masquerade' | 'unknown' for a process whose name is in BACKGROUND_PROCS."""
    exe = effective_exe(data)
    if exe:
        if trusted_exe(exe): return "trusted"
        return "masquerade"
    return "trusted" if _foreign_process(ev, proc) else "unknown"


def is_multi_tenant(dom):
    dom = str(dom or "").lower().rstrip(".")
    return any(_domain_match(dom, s) and dom != s for s in MULTI_TENANT_SUFFIXES)


def multi_tenant_suffix(dom):
    dom = str(dom or "").lower().rstrip(".")
    best = ""
    for s in MULTI_TENANT_SUFFIXES:
        if dom != s and _domain_match(dom, s) and len(s) > len(best): best = s
    return best


def _proc_name(p):
    if not p: return ""
    p = str(p).strip().lower()
    return p.rsplit("/", 1)[-1]


# ----------------------------------------------------------------------------- allowlist
def _load_allow():
    now = time.time()
    if now - _allow["ts"] < _ALLOW_TTL: return _allow["list"]
    try:
        from core import db
        v = db.kv_get("botfilter", "allow")
        good = []
        for x in (v or []):
            try: validate_allow(x); good.append(str(x).strip())
            except ValueError: log.warning("ignoring over-broad/invalid allowlist pattern %r", x)
        _allow["list"] = good
    except Exception:
        log.debug("allowlist load failed", exc_info=True)
    _allow["ts"] = now
    return _allow["list"]


def get_allowlist():
    """Stored patterns (including ignored invalid ones, so the user can see and delete them)."""
    _allow["ts"] = 0
    _load_allow()
    try:
        from core import db
        return [str(x).strip() for x in (db.kv_get("botfilter", "allow") or []) if str(x).strip()]
    except Exception:
        return list(_allow["list"])


def _save_allow(lst):
    from core import db
    db.kv_set("botfilter", "allow", lst)
    _allow["list"] = list(lst); _allow["ts"] = time.time()
    return list(lst)


_GLOB = set("*?[]")
BROAD_PORTS = {53, 80, 443, 22, 853}


def validate_allow(pattern):
    """Raise ValueError if the pattern is malformed or would match far too much (blast-radius guard)."""
    p = str(pattern or "").strip().lower()
    if not p or len(p) > 253: raise ValueError("bad pattern")
    if p.startswith("proc:"):
        lit = "".join(ch for ch in p[5:] if ch not in _GLOB)
        if len(lit) < 3 or p[5:].startswith(("*", "?", "[")):
            raise ValueError("proc: pattern needs a literal process name (at least 3 characters, no leading wildcard)")
        return p
    if p.startswith("port:"):
        try: port = int(p[5:].strip())
        except ValueError: raise ValueError("port: pattern must be a single port number")
        if not 0 < port < 65536: raise ValueError("port out of range")
        if port in BROAD_PORTS: raise ValueError(f"port:{port} would hide most traffic; allowlist a host or domain instead")
        return p
    if "/" in p:
        try: net = ipaddress.ip_network(p, strict=False)
        except ValueError: raise ValueError("bad CIDR")
        if net.prefixlen < (16 if net.version == 4 else 48):
            raise ValueError("CIDR too broad (minimum /16 for IPv4, /48 for IPv6)")
        return p
    rest = p[2:] if p.startswith("*.") else p
    if any(ch in _GLOB for ch in rest):
        raise ValueError("wildcards are only allowed as a leading '*.' (use a CIDR for IP ranges)")
    if "." not in rest and ":" not in rest:
        raise ValueError("pattern must be an IP, CIDR or a domain with at least two labels")
    if p.startswith("*.") and (rest in MULTI_TENANT_SUFFIXES or "." not in rest):
        raise ValueError(f"*.{rest} covers a whole TLD or a multi-tenant hosting platform; allowlist the exact host")
    return p


def add_allow(pattern):
    pattern = str(pattern or "").strip()
    validate_allow(pattern)
    lst = get_allowlist()
    if pattern not in lst: lst.append(pattern)
    return _save_allow(lst[-1000:])


def remove_allow(pattern):
    lst = [p for p in get_allowlist() if p != str(pattern or "").strip()]
    _save_allow(lst); _allow["ts"] = 0
    return get_allowlist()


def count_matches(pattern, since=None, limit=5000):
    """How many recent (non-noise) events a pattern would hide - shown to the analyst before adding it."""
    from core import db
    validate_allow(pattern)
    n = 0
    for e in db.query_events(since=since or time.time() - 86400, limit=limit):
        d = e.get("data") if isinstance(e.get("data"), dict) else {}
        try:
            if _allow_match(pattern.lower(), [i for i in (_ip(e.get("src_ip")), _ip(e.get("dst_ip"))) if i is not None],
                            (e.get("domain") or "").lower().rstrip("."), _proc_name(e.get("process")),
                            e.get("dst_port") if e.get("direction") != "in" else e.get("src_port")):
                n += 1
        except Exception:
            continue
    return n


def _allow_match(pat, ips, dom, proc, port):
    pl = pat.lower()
    if pl.startswith("proc:"):
        return bool(proc) and fnmatch.fnmatch(proc, pl[5:])
    if pl.startswith("port:"):
        return port is not None and pl[5:].strip() == str(port)
    if "/" in pl:
        try:
            net = ipaddress.ip_network(pl, strict=False)
            return any(i is not None and i.version == net.version and i in net for i in ips)
        except ValueError:
            pass
    if dom and (fnmatch.fnmatch(dom, pl) or (pl.startswith("*.") and _domain_match(dom, pl[2:])) or dom == pl):
        return True
    return any(i is not None and fnmatch.fnmatch(str(i), pl) for i in ips)


# ----------------------------------------------------------------------------- classify
def _blocklisted(ev, data, rips, dom):
    bl = data.get("blocklists") if isinstance(data, dict) else None
    if bl: return list(bl) if isinstance(bl, (list, tuple, set)) else [str(bl)]
    try:
        from intel import reputation
        for ip in rips:
            if ip is not None and not ip.is_private:
                hit = reputation.is_bad_ip(str(ip))
                if hit: return list(hit)
        if dom:
            hit = reputation.is_bad_domain(dom)
            if hit: return list(hit)
    except Exception:
        pass
    return []


def _classify(ev, count=True):
    kind = ev.get("kind") or ""
    data = ev.get("data") or {}
    if not isinstance(data, dict): data = {}
    direction = ev.get("direction")
    src, dst = _ip(ev.get("src_ip")), _ip(ev.get("dst_ip"))
    dom = (ev.get("domain") or data.get("domain") or "").strip().lower().rstrip(".")
    proc = _proc_name(ev.get("process"))
    # remote endpoint(s)
    if direction == "in": rips, rport, lport = [src], ev.get("src_port"), ev.get("dst_port")
    elif direction == "out": rips, rport, lport = [dst], ev.get("dst_port"), ev.get("src_port")
    else: rips, rport, lport = [src, dst], ev.get("dst_port"), ev.get("src_port")
    if kind == "syn_in": rips, rport, lport = [src], ev.get("dst_port"), ev.get("dst_port")

    # 1. blocklisted -> never noise
    bl = _blocklisted(ev, data, [i for i in rips if i is not None], dom)
    if bl: return False, "blocklisted:" + ",".join(map(str, bl[:3]))
    # 1b. processes running from suspicious locations are never noise (even if named like a system daemon)
    upgraded = exe_upgraded(data)
    exe = effective_exe(data)
    if exe and (exe.startswith(SUSPICIOUS_EXE_PREFIXES) or
                (not upgraded and (exe.endswith("(deleted)") or data.get("exe_deleted")))):
        return False, "suspicious executable path"
    if proc in BACKGROUND_PROCS and exe and not trusted_exe(exe):
        return False, "daemon name from untrusted path"

    # 2. user allowlist
    for pat in _load_allow():
        try:
            if _allow_match(pat, [i for i in (src, dst) if i is not None], dom, proc, rport):
                return True, "allowlist:" + pat
        except Exception:
            continue

    # 3a. network-level noise
    if kind in NETWORK_KINDS:
        if kind == "conn_listen":
            lip = _ip(ev.get("src_ip") or ev.get("dst_ip") or data.get("laddr"))
            if lip is not None and lip.is_loopback: return True, "loopback listener"
            return False, ""
        sa, da = _special(src), _special(dst)
        if sa == "loopback" and (da == "loopback" or dst is None): return True, "loopback"
        if da in ("multicast", "broadcast", "link-local"): return True, da
        if sa == "link-local" and da in ("link-local", ""):
            if dst is None or dst.is_private or dst.is_link_local: return True, "link-local"
        for p in (rport, lport):
            try: p = int(p)
            except (TypeError, ValueError): continue
            if p in NOISE_PORTS and (kind != "syn_in" or p in (5353, 1900, 5355, 137, 138, 123)):
                return True, NOISE_PORTS[p]
        if kind == "syn_in":
            who = known_scanner(data)
            if who:
                if count:
                    with _lock:
                        if len(_scanners) < MAX_SCANNERS or str(src) in _scanners: _scanners[str(src)] += 1
                return True, "internet scanner (%s)" % who
        if proc in BACKGROUND_PROCS and daemon_trust(ev, proc, data) == "trusted":
            ports = BACKGROUND_PROCS[proc]
            try: rp = int(rport) if rport is not None else None
            except (TypeError, ValueError): rp = None
            if ports is None or rp in ports or (rp is None and kind != "conn_new"):
                return True, "background process " + proc

    # 3b. DNS noise
    if kind == "dns_query" or dom:
        qtype = str(data.get("qtype") or "").upper()
        if kind == "dns_query" and (qtype in ("PTR", "12") or dom.endswith(".arpa")): return True, "PTR/arpa lookup"
        if dom:
            if dom.endswith(LOCAL_NAME_SUFFIXES) or "." not in dom: return True, "local name"
            for suf, why in NOISE_DOMAIN_SUFFIXES.items():     # provider-only infrastructure first
                if _domain_match(dom, suf): return True, why
            if is_multi_tenant(dom): return True, "multi-tenant host"
            for sub, why in NOISE_DOMAIN_SUBSTRINGS.items():
                if sub in dom: return True, why
            for suf in AD_TRACKER_SUFFIXES:
                if _domain_match(dom, suf): return True, "ad/tracker"
        if kind == "dns_query" and proc in BACKGROUND_PROCS and not dom and daemon_trust(ev, proc, data) == "trusted":
            return True, "background process " + proc

    # 3c. session noise
    if kind in SESSION_KINDS:
        svc = str(data.get("service") or "").lower()
        if svc in QUIET_SESSION_SERVICES or svc.startswith("systemd-user"): return True, "%s session" % (svc or "system")
        if (ev.get("user") or "").lower() in QUIET_USERS: return True, "system account session"
        raw = str(data.get("raw") or "").lower()
        if "cron:session" in raw or "systemd-user:session" in raw: return True, "cron/systemd-user session"
    return False, ""


def known_scanner(data):
    """Return the scanner name if the event's enrichment *verifiably* identifies a research scanner, else ''."""
    if not isinstance(data, dict): return ""
    org = " ".join(str(data.get(k) or "") for k in ("org", "as_name", "asn_org")).lower()
    for o in SCANNER_ORGS:
        if o in org: return o
    rdns = str(data.get("rdns") or "").lower().rstrip(".")
    if rdns and (data.get("rdns_verified") is True or data.get("fcrdns") is True):
        for d in SCANNER_DOMAINS:
            if _domain_match(rdns, d): return d
    return ""


def classify(event, count=True):
    """-> (is_noise: bool, reason: str). Never raises. count=False re-classifies without touching the noise stats
    (and without counting scanner hits)."""
    try:
        noise, reason = _classify(event or {}, count)
    except Exception:
        log.debug("classify failed", exc_info=True)
        noise, reason = False, ""
    if not count: return noise, reason
    with _lock:
        _stats["total"] += 1
        if noise:
            _stats["noise"] += 1
            key = reason.split(" (")[0] if reason.startswith("internet scanner") else reason
            if len(_reasons) < 500 or key in _reasons: _reasons[key] += 1
    return noise, reason


def scanner_count(ip=None):
    with _lock:
        return _scanners.get(ip, 0) if ip else sum(_scanners.values())


def stats():
    with _lock:
        return {"total": _stats["total"], "noise": _stats["noise"], "by_reason": dict(_reasons.most_common(50)),
                "scanners": dict(_scanners.most_common(50)), "scanner_hits": sum(_scanners.values())}


def status():
    s = stats()
    return {"ok": True, "detail": "%d/%d events classified as noise; %d allowlist patterns"
            % (s["noise"], s["total"], len(_allow["list"]))}
