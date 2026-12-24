"""Phishing analyzer — domains, URLs, IPs and .eml files.  Blueprint name "phish" -> /api/phish/...

HTTP ENDPOINTS
  POST /api/phish/analyze
       JSON {"target": "<domain | URL | IP | email address>", "deep": false}
         - target type is auto-detected; defanged input is accepted (hxxp://, example[.]com, (dot)).
         - deep=true additionally runs WHOIS, DNS (A/AAAA/MX/NS/TXT/SPF/DMARC), TLS certificate and an
           HTTP HEAD redirect chain (max 5 hops, 5 s timeouts, no body download). Only on demand.
       or multipart/form-data with file field "eml" (raw RFC822 message; offline analysis only, max 25 MB).
       -> 200 analysis dict (shape below) + "event_id" (and "alert_id" if malicious); 400 {"error"} on bad input.
       Every analysis stores a `phish_scan` event (source "phish", data.origin "manual"). A malicious result raises
       alert rule "phishing_analysis" (MITRE T1566 / .001 attachment / .002 link) with severity LOW (1) — it is
       an analyst lookup, not host activity — escalated to HIGH (3) only if this host already has DNS/connection
       events for the indicator (data.host_contacted). Alert entity = the attacker indicator (result "entity":
       redirect/wrapper target, worst link domain, ...), never the redirector / a well-known legit domain.
       Mailbox scans (source "mailbox") use severity 3 malicious / 2 suspicious.
  GET  /api/phish/history?limit=50&source=phish|mailbox|all
       -> [{"id","ts","source","severity","target","type","verdict","score","registrable","brand_match",
            "findings":[top 5],"subject","from"}]  newest first (subject/from only for emails).

ANALYSIS RESULT SHAPE (analyze_domain / analyze_url / analyze_ip / analyze_eml)
  {"target": str, "type": "domain"|"url"|"ip"|"email", "verdict": "malicious"|"suspicious"|"likely_safe"|"unknown",
   "score": 0-100, "findings": [{"severity":0-4, "title":str, "detail":str}]  (most severe first),
   "registrable": str, "brand_match": str|None, "whois": {}, "dns": {}, "tls": {}, "redirects": [],
   "iocs": {"domains": [], "ips": [], "urls": []}, "deep": bool, "elapsed_ms": float,
   "entity": str (optional; attacker indicator alerts should use — falls back to registrable),
   "via": str|None (redirector/wrapper host when the verdict comes from its target), "redirect_target": str|None}
  type "url" adds: "url", "host", "final_url" (deep only).
  type "ip" adds: "reputation": {...} (intel.reputation.lookup_ip).
  type "email" adds: "headers" {subject, from, from_addr, display_name, reply_to, return_path, to, date, message_id},
     "auth" {spf, dkim, dmarc, raw}, "received": [{from, by, ip, date}] (origin first),
     "urls": [{url, text, verdict, score, findings:[top 3]}], "attachments": [{name, content_type, size, sha256,
     risk 0-4, reasons[]}]. The message body itself is never returned.
  deep results may add "reputation" and "whois": {registrar, creation_date, age_days, expiration_date, name_servers..},
     "dns": {a, aaaa, mx, ns, spf, dmarc, txt, nxdomain?}, "tls": {subject, issuer, not_before, not_after, san[],
     age_days, days_left, verified, verify_error?}, "redirects": [{url, status, location, server} | {url, error}].

PYTHON API
  analyze_domain(d, deep=False, offline=None) -> dict  offline path: NO network, cached, well under 5 ms
  analyze_url(u, deep=False, offline=None)    -> dict
  analyze_ip(ip, deep=False)                  -> dict
  analyze_eml(raw_bytes)                      -> dict  (always offline)
  analyze_target(text, deep=False)            -> dict  auto-detect + dispatch
  registrable(host) -> str ; record(result, source="phish") -> (event_id, alert_id)
Verdict thresholds: score >= 70 or blocklist hit -> malicious; >= 30 -> suspicious; else likely_safe.
"""
import email, hashlib, ipaddress, logging, math, os, re, socket, ssl, tempfile, threading, time, unicodedata
import urllib.error, urllib.parse, urllib.request
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser

from . import brands as B

log = logging.getLogger("phishing.analyzer")
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"

# ---------------------------------------------------------------- public-suffix handling (compact)
MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk", "nhs.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au", "co.nz", "org.nz", "net.nz", "govt.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "com.br", "net.br", "org.br", "gov.br", "com.cn", "net.cn", "org.cn",
    "gov.cn", "com.mx", "org.mx", "gob.mx", "co.in", "net.in", "org.in", "gov.in", "ac.in", "co.za", "org.za", "gov.za",
    "com.ar", "com.tr", "gov.tr", "com.sg", "gov.sg", "com.hk", "com.tw", "co.kr", "or.kr", "go.kr", "co.il", "org.il",
    "com.my", "com.ph", "com.pk", "com.ua", "com.ru", "com.pl", "com.co", "com.pe", "com.ve", "com.ec", "com.ng",
    "com.eg", "com.sa", "com.vn", "co.th", "in.th", "co.id", "or.id", "go.id", "ac.id", "com.bd", "com.np", "co.ke",
    "com.gh", "com.es", "com.pt", "co.at", "or.at", "com.gr", "com.cy", "com.mt", "co.ve", "com.uy", "com.py",
    "gc.ca", "qc.ca", "on.ca", "bc.ca", "ab.ca", "mb.ca", "sk.ca", "ns.ca", "nb.ca", "nl.ca", "pe.ca",
}
# free hosting / dynamic DNS: each customer gets its own "registrable" name
HOSTING_SUFFIXES = {
    "github.io", "gitlab.io", "blogspot.com", "herokuapp.com", "appspot.com", "firebaseapp.com", "web.app",
    "pages.dev", "workers.dev", "netlify.app", "vercel.app", "azurewebsites.net", "ngrok.io", "ngrok-free.app",
    "ngrok.app", "glitch.me", "repl.co", "replit.app", "weebly.com", "wixsite.com", "000webhostapp.com",
    "duckdns.org", "no-ip.org", "ddns.net", "hopto.org", "zapto.org", "r2.dev", "onrender.com", "fly.dev",
    "surge.sh", "webflow.io", "framer.app", "godaddysites.com", "square.site", "myshopify.com", "wordpress.com",
    "trycloudflare.com", "loca.lt", "serveo.net", "translate.goog",
}
MULTI_SUFFIXES |= HOSTING_SUFFIXES
THREE_PART = {"gouv.qc.ca", "gov.on.ca", "gov.bc.ca", "s3.amazonaws.com", "sites.google.com", "ipfs.dweb.link"}
LEGIT = B.legit_domains()


def _is_ip(h):
    try:
        ipaddress.ip_address((h or "").strip("[]"))
        return True
    except ValueError:
        return False


def _clean_host(h):
    h = (h or "").strip().lower().rstrip(".")
    if "://" in h:
        try:
            h = urllib.parse.urlsplit(h).hostname or ""
        except ValueError:
            pass
    h = h.split("/")[0].split("?")[0].split("#")[0]
    if "@" in h:
        h = h.rsplit("@", 1)[1]
    if h.startswith("[") and "]" in h:
        return h[1:h.index("]")]
    if h.count(":") == 1:
        h = h.split(":")[0]
    return h.rstrip(".")


def _to_ascii(h):
    if all(ord(c) < 128 for c in h):
        return h
    out = []
    for lab in h.split("."):
        try:
            out.append(lab.encode("idna").decode("ascii") if any(ord(c) > 127 for c in lab) else lab)
        except Exception:
            out.append(lab)
    return ".".join(out)


def _to_unicode(h):
    if "xn--" not in h:
        return h
    out = []
    for lab in h.split("."):
        if lab.startswith("xn--"):
            try:
                lab = lab.encode("ascii").decode("idna")
            except Exception:
                try:
                    lab = lab[4:].encode("ascii").decode("punycode")
                except Exception:
                    pass
        out.append(lab)
    return ".".join(out)


def registrable(host):
    """Registrable domain (eTLD+1) using a compact suffix list. IPs are returned unchanged."""
    h = _to_ascii(_clean_host(host))
    if not h or _is_ip(h):
        return h
    labels = h.split(".")
    if len(labels) <= 2:
        return h
    if len(labels) >= 4 and ".".join(labels[-3:]) in THREE_PART:
        return ".".join(labels[-4:])
    if ".".join(labels[-2:]) in MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_gov(h):
    h = h or ""
    for s in B.GOV_SUFFIXES:
        bare = s.lstrip(".")
        if h == bare or h.endswith("." + bare):
            return True
    return False


def _is_legit(host):
    reg = registrable(host)
    return reg in LEGIT or host in LEGIT or _is_gov(host)


def _brand_of_legit(host):
    reg = registrable(host)
    if _is_gov(host):
        return "gov"
    for k, v in B.BRANDS.items():
        if reg in v["domains"] or host in v["domains"]:
            return k
    return None


# ---------------------------------------------------------------- homoglyphs / lookalikes
CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "т": "t",
    "у": "y", "х": "x", "ѕ": "s", "і": "i", "ї": "i", "ј": "j", "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w",
    "ь": "b", "п": "n", "г": "r", "ɡ": "g",
    # Greek
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "ω": "w", "μ": "u", "γ": "y",
    # Armenian / misc latin
    "ո": "n", "ս": "u", "ց": "g", "օ": "o", "հ": "h", "ı": "i", "ł": "l", "ø": "o", "đ": "d", "ħ": "h", "ŀ": "l",
}
_DMAP = {"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g", "$": "s", "@": "a", "!": "i", "|": "l"}
DIGIT_L = str.maketrans({**_DMAP, "1": "l"})
DIGIT_I = str.maketrans({**_DMAP, "1": "i"})


def _skeleton(s):
    """Map unicode confusables + accents to ASCII."""
    out = []
    for ch in s:
        if ch in CONFUSABLES:
            out.append(CONFUSABLES[ch])
        elif ord(ch) > 127:
            d = "".join(c for c in unicodedata.normalize("NFKD", ch) if ord(c) < 128)
            out.append(d or ch)
        else:
            out.append(ch)
    return "".join(out)


def _variants(s):
    """Raw string first, then normalised variants (homoglyph / digit / rn->m / vv->w)."""
    base = _skeleton(s)
    vs = [s]
    for v in (base, base.translate(DIGIT_L), base.translate(DIGIT_I)):
        for w in (v, v.replace("rn", "m").replace("vv", "w")):
            if w not in vs:
                vs.append(w)
    return vs


def _lev(a, b, maxd=2):
    if abs(len(a) - len(b)) > maxd:
        return maxd + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
        if min(cur) > maxd:
            return maxd + 1
        prev = cur
    return prev[-1]


def _entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(x) for x in set(s)))


def _mixed_script(label):
    scripts = set()
    for ch in label:
        if ch.isalpha():
            if ord(ch) < 128:
                scripts.add("LATIN")
            else:
                try:
                    scripts.add(unicodedata.name(ch).split()[0])
                except ValueError:
                    pass
    return len(scripts) > 1, scripts


def _brand_hits(text):
    """Return [(brand, variant_index)] for brands contained in `text` (variant 0 = literal match).
    Brands of <=4 chars must be a whole token (split on . - _)."""
    hits = []
    vs = _variants(text)
    for brand in B.BRANDS:
        if brand == "gov":
            continue
        for i, v in enumerate(vs):
            toks = re.split(r"[.\-_]", v)
            if (len(brand) >= 5 and brand in v.replace("-", "")) or brand in toks:
                hits.append((brand, i))
                break
    hits.sort(key=lambda x: (x[1], -len(x[0])))
    return hits


# ---------------------------------------------------------------- reputation glue (W5 module; optional)
def _rep():
    try:
        from intel import reputation
        return reputation
    except Exception:
        return None


def _blocklists_fast(host):
    r = _rep()
    if not r:
        return []
    out = []
    for h in {host, registrable(host)}:
        try:
            out += list(r.is_bad_domain(h) or [])
        except Exception:
            pass
    return sorted(set(out))


def _cfg(k):
    try:
        from core import config
        return config.get(k)
    except Exception:
        return None


# ---------------------------------------------------------------- result helpers
class _R:
    def __init__(self, target, typ):
        self.d = {"target": target, "type": typ, "verdict": "unknown", "score": 0, "findings": [], "registrable": "",
                  "brand_match": None, "whois": {}, "dns": {}, "tls": {}, "redirects": [],
                  "iocs": {"domains": [], "ips": [], "urls": []}, "deep": False}
        self.points = 0.0
        self.blocklisted = False

    def add(self, sev, title, detail="", pts=0):
        self.d["findings"].append({"severity": int(sev), "title": title, "detail": str(detail)[:500]})
        self.points += pts

    def ioc(self, kind, v):
        if v and v not in self.d["iocs"][kind] and len(self.d["iocs"][kind]) < 200:
            self.d["iocs"][kind].append(v)

    def finish(self, t0=None):
        sc = max(0, min(100, int(round(self.points))))
        self.d["score"] = sc
        if self.blocklisted or sc >= 70:
            self.d["verdict"] = "malicious"
        elif sc >= 30:
            self.d["verdict"] = "suspicious"
        else:
            self.d["verdict"] = "likely_safe"
        self.d["findings"].sort(key=lambda f: -f["severity"])
        if t0 is not None:
            self.d["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        return self.d


def _has_blocklist(res):
    return any("blocklist" in f["title"].lower() and f["severity"] >= 3 for f in res.get("findings", []))


def _merge(r, sub, prefix="", scale=1.0, keep_info=False):
    for f in sub.get("findings", []):
        if f["severity"] == 0 and not keep_info:
            continue
        r.d["findings"].append({**f, "title": prefix + f["title"]})
    r.points += sub.get("score", 0) * scale
    if _has_blocklist(sub):
        r.blocklisted = True
    for k in ("domains", "ips", "urls"):
        for v in sub.get("iocs", {}).get(k, []):
            r.ioc(k, v)
    if not r.d["brand_match"]:
        r.d["brand_match"] = sub.get("brand_match")


def _copy(d):
    out = dict(d)
    out["findings"] = [dict(f) for f in d["findings"]]
    out["iocs"] = {k: list(v) for k, v in d["iocs"].items()}
    for k in ("whois", "dns", "tls"):
        out[k] = dict(d[k])
    out["redirects"] = list(d["redirects"])
    return out


# ---------------------------------------------------------------- domain analysis
_cache = {}
_cache_lock = threading.Lock()
CACHE_TTL, CACHE_MAX = 600, 5000


def analyze_domain(d, deep=False, offline=None):
    """Analyze a hostname/domain. deep=False (or offline=True) never touches the network:
    pure computation + in-memory blocklist lookup, cached for 10 minutes."""
    if offline:
        deep = False
    host = _clean_host(str(d or "")[:1024])
    if not deep:
        with _cache_lock:
            c = _cache.get(host)
        if c and time.time() - c[0] < CACHE_TTL:
            return _copy(c[1])
    t0 = time.perf_counter()
    res = _analyze_domain_offline(host, t0)
    if deep:
        try:
            _deep_domain(res, host)
        except Exception as e:
            log.exception("deep domain")
            res["findings"].append({"severity": 0, "title": "Deep analysis error", "detail": str(e)})
        res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        return res
    with _cache_lock:
        if len(_cache) >= CACHE_MAX:
            for k in list(_cache)[: CACHE_MAX // 4]:
                _cache.pop(k, None)
        _cache[host] = (time.time(), res)
    return _copy(res)


def _analyze_domain_offline(host, t0):
    r = _R(host, "domain")
    if not host or len(host) > 253 or not re.match(r"^[\w.\-]+$", host, re.UNICODE) or "." not in host:
        r.add(0, "Not a valid hostname", host)
        d = r.finish(t0)
        d["verdict"] = "unknown"
        return d
    if _is_ip(host):
        r.d["registrable"] = host
        r.ioc("ips", host)
        r.add(2, "IP literal instead of a domain", host, 15)
        return r.finish(t0)
    ascii_h = _to_ascii(host)
    uni_h = _to_unicode(ascii_h)
    reg = registrable(ascii_h)
    r.d["registrable"] = reg
    r.ioc("domains", ascii_h)

    bl = _blocklists_fast(ascii_h)
    if bl:
        r.blocklisted = True
        r.add(4, "Domain on threat blocklist", ", ".join(bl), 80)

    if _is_legit(ascii_h):
        b = _brand_of_legit(ascii_h)
        r.d["brand_match"] = b
        r.add(0, "Known legitimate domain", f"{reg} belongs to {b or 'a well-known service'}")
        return r.finish(t0)

    labels_u = uni_h.split(".")
    reg_u = _to_unicode(reg)
    n_reg = reg_u.count(".") + 1
    sub_u = labels_u[:-n_reg] if len(labels_u) > n_reg else []
    core_u = reg_u.split(".")[0]
    suffix = reg.split(".", 1)[1] if "." in reg else ""
    tld = ascii_h.rsplit(".", 1)[-1]

    # IDN / punycode
    if "xn--" in ascii_h:
        r.add(2, "Punycode / internationalized domain", f"{ascii_h} displays as {uni_h}", 15)
        for lab in labels_u:
            mixed, scripts = _mixed_script(lab)
            if mixed:
                r.add(3, "Mixed-script label (homograph attack)", f"'{lab}' mixes {', '.join(sorted(scripts))}", 30)
                break

    # brand impersonation in the registrable name itself
    brand_found = None
    lookalike = 0          # points from pure lookalike (homoglyph / edit-distance) findings
    hits = _brand_hits(core_u)
    if hits:
        brand, vi = hits[0]
        legit = ", ".join(B.BRANDS[brand]["domains"][:3])
        if vi == 0:
            short = len(brand) <= 4
            r.add(2 if short else 3, f"Brand '{brand}' in unrelated domain",
                  f"{reg} is not an official {brand} domain ({legit})", 25 if short else 40)
        else:
            r.add(4, f"Homoglyph lookalike of '{brand}'",
                  f"'{core_u}' normalises to '{_variants(core_u)[vi]}'; official: {legit}", 70)
            lookalike = 70
        brand_found = brand
    else:  # typosquatting by edit distance
        sk = _skeleton(core_u)
        toks = {t for t in re.split(r"[\-_]", sk) if len(t) >= 4} | {sk.replace("-", "")}
        best = None
        for brand in B.BRANDS:
            L = len(brand)
            if L < 5:
                continue
            for t in toks:
                dist = _lev(t, brand, 2)
                if dist == 0 or dist > 2:
                    continue
                if L == 5:
                    pts = 25 if dist == 1 else 0
                elif L == 6:
                    pts = 45 if dist == 1 else 20
                else:
                    pts = 45 if dist == 1 else 30
                if pts and (not best or pts > best[2]):
                    best = (brand, t, pts, dist)
        if best:
            brand, t, pts, dist = best
            r.add(3 if pts >= 40 else 2, f"Typosquat lookalike of '{brand}'",
                  f"'{t}' is {dist} edit(s) from '{brand}' (official: {', '.join(B.BRANDS[brand]['domains'][:2])})", pts)
            lookalike = pts
            brand_found = brand

    # brand / legit domain embedded in subdomain
    if sub_u:
        subtxt = ".".join(sub_u)
        dotted = "." + subtxt + "."
        emb = None
        for i in range(len(sub_u) - 1):
            cand = ".".join(sub_u[i:i + 2])
            if cand in LEGIT:
                emb = cand
                break
        if emb:
            r.add(4, "Legitimate domain embedded in subdomain", f"'{emb}' appears before the real domain {reg}", 55)
            brand_found = brand_found or _brand_of_legit(emb)
        else:
            sh = _brand_hits(subtxt)
            if sh:
                brand, vi = sh[0]
                short = len(brand) <= 4
                r.add(2 if short else 4, f"Brand '{brand}' in subdomain of unrelated domain",
                      f"{subtxt}.{reg} — the real domain is {reg}", 25 if short else 50)
                brand_found = brand_found or brand
        del dotted
    # government impersonation
    toks_all = re.split(r"[.\-_]", ".".join(labels_u[:-1]))
    if any(t in ("gov", "gouv", "govt", "government") for t in toks_all):
        r.add(3, "Government impersonation", f"'gov' token in non-government domain {reg}", 35)
        brand_found = brand_found or "gov"
    r.d["brand_match"] = brand_found

    # keyword stuffing
    kws = [k for k in B.KEYWORDS if k in ascii_h]
    if len(kws) >= 2:
        r.add(2 if not brand_found else 3, "Credential-phishing keywords in hostname", ", ".join(kws[:6]),
              min(30, 10 * len(kws)) + (12 if brand_found else 0))
    elif kws:
        r.add(1 if not brand_found else 3, "Phishing keyword in hostname" + (" next to brand name" if brand_found else ""),
              kws[0], 8 + (22 if brand_found else 0))

    # TLD
    w = B.SUSPICIOUS_TLDS.get(tld)
    if w:
        w = min(w, 3)
        r.add(w, f"Suspicious TLD .{tld}", "TLD frequently abused for phishing/malware", {1: 8, 2: 15, 3: 22}[w])

    # structure
    core_a = reg.split(".")[0]
    if core_a.count("-") >= 3:
        r.add(1, "Many hyphens in domain", core_a, 10)
    if sum(c.isdigit() for c in core_a) >= 4 and not core_a.isdigit():
        r.add(1, "Many digits in domain", core_a, 8)
    if len(sub_u) >= 4:
        r.add(1, "Excessive subdomain depth", f"{len(sub_u)} subdomain levels", 10)
    if len(ascii_h) > 70:
        r.add(1, "Very long hostname", f"{len(ascii_h)} characters", 5)
    if len(core_a) >= 10 and "xn--" not in core_a:
        ent = _entropy(core_a)
        vowels = sum(c in "aeiou" for c in core_a) / len(core_a)
        if ent >= 3.3 and (vowels < 0.25 or sum(c.isdigit() for c in core_a) >= 3):
            r.add(1, "High-entropy / DGA-like label", f"'{core_a}' entropy {ent:.2f}", 12)
    if suffix in HOSTING_SUFFIXES:
        r.add(1, "Hosted on free hosting / dynamic DNS", suffix, 10 if (brand_found or kws) else 3)
    if lookalike:
        r.d["lookalike_points"] = lookalike
        # A lookalike name alone is not proof: brands register their own typo/homoglyph domains defensively
        # (paypa1.com, g00gle.com...). Without any other signal, cap at "suspicious"; deep mode can clear it.
        if not r.blocklisted and r.points - lookalike < 1 and r.points >= 70:
            r.points = 65
            r.add(0, "Lookalike name is the only signal",
                  "capped at suspicious - brands often own defensive lookalike registrations; run deep analysis "
                  "(WHOIS registrar / age) to confirm")
    return r.finish(t0)


# ---------------------------------------------------------------- deep checks (network; on demand only)
def _with_timeout(fn, timeout):
    box = {}

    def run():
        try:
            box["r"] = fn()
        except Exception as e:
            box["e"] = e
    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(timeout)
    if th.is_alive():
        raise TimeoutError(f"timed out after {timeout}s")
    if "e" in box:
        raise box["e"]
    return box.get("r")


def _first_dt(v):
    if isinstance(v, (list, tuple)):
        v = [x for x in v if x] or [None]
        try:
            v = min(v)
        except TypeError:
            v = v[0]
    return v


def _whois(reg):
    import datetime as dt
    import whois
    w = _with_timeout(lambda: whois.whois(reg, quiet=True, timeout=8), 12)
    if not w:
        return {}
    out = {}
    get = w.get if hasattr(w, "get") else (lambda k: None)
    for k in ("registrar", "org", "country", "name_servers", "status", "emails", "domain_name", "dnssec"):
        v = get(k)
        if v:
            out[k] = sorted(set(str(x).lower() for x in v))[:8] if isinstance(v, (list, tuple, set)) else str(v)
    for k in ("creation_date", "updated_date", "expiration_date"):
        v = _first_dt(get(k))
        if isinstance(v, dt.datetime):
            out[k] = v.strftime("%Y-%m-%d")
            if k == "creation_date":
                now = dt.datetime.now(v.tzinfo) if v.tzinfo else dt.datetime.now()
                out["age_days"] = (now - v).days
        elif v:
            out[k] = str(v)
    return out


def _dns(host, reg):
    import dns.resolver
    res = dns.resolver.Resolver()
    res.lifetime = 3
    res.timeout = 2
    out = {}

    def q(name, rt):
        try:
            return [a.to_text() for a in res.resolve(name, rt)]
        except dns.resolver.NXDOMAIN:
            if name in (host, reg):
                out["nxdomain"] = True
            return []
        except Exception:
            return []
    out["a"] = q(host, "A")
    out["aaaa"] = q(host, "AAAA")
    out["mx"] = q(reg, "MX")
    out["ns"] = q(reg, "NS")
    txt = [t.strip('"') for t in q(reg, "TXT")]
    out["spf"] = next((t for t in txt if t.lower().startswith("v=spf1")), None)
    dm = [t.strip('"') for t in q("_dmarc." + reg, "TXT")]
    out["dmarc"] = next((t for t in dm if t.lower().startswith("v=dmarc1")), None)
    out["txt"] = txt[:10]
    if out["a"] or out["aaaa"] or out["mx"] or out["ns"]:
        out.pop("nxdomain", None)
    return out


def _parse_cert(c):
    def flat(x):
        d = {}
        for rdn in x or ():
            for k, v in rdn:
                d[k] = v
        return d
    out = {"subject": flat(c.get("subject")), "issuer": flat(c.get("issuer")),
           "not_before": c.get("notBefore"), "not_after": c.get("notAfter"),
           "san": [v for k, v in c.get("subjectAltName", ()) if k == "DNS"][:50], "serial": c.get("serialNumber")}
    try:
        out["age_days"] = round((time.time() - ssl.cert_time_to_seconds(c["notBefore"])) / 86400, 1)
        out["days_left"] = round((ssl.cert_time_to_seconds(c["notAfter"]) - time.time()) / 86400, 1)
    except Exception:
        pass
    return out


# ---- SSRF guard: deep checks only ever connect to public (globally routable) addresses.
# The dashboard runs on the user's laptop; a crafted URL/redirect must not make it probe localhost, the LAN,
# link-local/cloud-metadata (169.254.169.254) or other reserved space. We resolve once, validate every address,
# and connect to the validated IP directly (no second resolution -> no DNS-rebinding window).
ALLOWED_PORTS = {80, 443, 8080, 8443}


class BlockedTarget(Exception):
    pass


def _public_ip(a):
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    if a.version == 6 and (a.sixtofour or a.teredo):
        return False
    return a.is_global and not a.is_multicast and not a.is_reserved


def _resolve_public(host, port):
    """-> first public IP str for host; raises BlockedTarget for private/loopback/link-local/reserved targets."""
    h = (host or "").strip("[]")
    if not h:
        raise BlockedTarget("empty host")
    if port not in ALLOWED_PORTS:
        raise BlockedTarget(f"port {port} not allowed (only {sorted(ALLOWED_PORTS)})")
    try:  # IP literals: validate directly, no resolver call
        lit = ipaddress.ip_address(h.split("%")[0])
        if not _public_ip(lit):
            raise BlockedTarget(f"{h} is a non-public address - not contacted")
        return str(lit)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, port, type=socket.SOCK_STREAM)
    except OSError as e:
        raise BlockedTarget(f"cannot resolve {h}: {e}")
    addrs = []
    for fam, _, _, _, sa in infos:
        try:
            addrs.append(ipaddress.ip_address(sa[0].split("%")[0]))
        except ValueError:
            continue
    if not addrs:
        raise BlockedTarget(f"no address for {h}")
    bad = [str(a) for a in addrs if not _public_ip(a)]
    if bad:  # any non-public answer -> refuse (split-horizon / rebinding tricks)
        raise BlockedTarget(f"{h} resolves to non-public address {bad[0]} - not contacted")
    v4 = [a for a in addrs if a.version == 4]
    return str((v4 or addrs)[0])


def _connect(host, port, timeout=5):
    ip = _resolve_public(host, port)
    return socket.create_connection((ip, port), timeout=timeout)


def _tls(host, port=443):
    out = {}
    sni = None if _is_ip(host) else host
    try:
        ctx = ssl.create_default_context()
        with _connect(host, port) as s:
            with ctx.wrap_socket(s, server_hostname=sni) as ss:
                out = _parse_cert(ss.getpeercert())
                out["verified"] = True
                out["version"] = ss.version()
        return out
    except BlockedTarget as e:
        return {"error": str(e)[:200], "blocked": True}
    except ssl.SSLCertVerificationError as e:
        out = {"verified": False, "verify_error": getattr(e, "verify_message", None) or str(e)[:200]}
    except Exception as e:
        return {"error": str(e)[:200]}
    try:  # fetch the unverified cert to still show issuer/SANs
        ctx = ssl._create_unverified_context()
        with _connect(host, port) as s:
            with ctx.wrap_socket(s, server_hostname=sni) as ss:
                der = ss.getpeercert(binary_form=True)
                out["version"] = ss.version()
        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(ssl.DER_cert_to_PEM_cert(der))
            out.update(_parse_cert(ssl._ssl._test_decode_cert(path)))
        finally:
            os.unlink(path)
    except Exception as e:
        out["error"] = str(e)[:200]
    return out


def _head(url, timeout=5):
    """One HEAD request to a validated public IP (Host/SNI = original host). -> (status, location, server)."""
    import http.client
    p = urllib.parse.urlsplit(url)
    host = p.hostname or ""
    port = p.port or (443 if p.scheme == "https" else 80)
    sock = _connect(host, port, timeout)
    try:
        if p.scheme == "https":
            sock = ssl._create_unverified_context().wrap_socket(sock, server_hostname=None if _is_ip(host) else host)
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = sock
        path = (p.path or "/") + ("?" + p.query if p.query else "")
        conn.request("HEAD", path, headers={"User-Agent": UA, "Accept": "*/*", "Connection": "close"})
        r = conn.getresponse()
        return r.status, r.getheader("Location"), r.getheader("Server")
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _redirect_chain(url, max_hops=5):
    """HEAD-only redirect walk (no body download), http/https only, public IPs + web ports only, 5 s per hop."""
    chain = []
    for _ in range(max_hops + 1):
        try:
            sp = urllib.parse.urlsplit(url)
            _ = sp.port
        except ValueError as e:
            chain.append({"url": url[:500], "error": f"invalid URL: {e}"})
            break
        if sp.scheme not in ("http", "https"):
            chain.append({"url": url[:500], "error": "non-http scheme, not followed"})
            break
        try:
            status, loc, server = _head(url)
        except BlockedTarget as e:
            chain.append({"url": url[:500], "error": f"blocked: {e}", "blocked": True})
            break
        except Exception as e:
            chain.append({"url": url[:500], "error": str(e)[:200]})
            break
        chain.append({"url": url[:500], "status": status, "location": (loc or None) and loc[:500], "server": server})
        if loc and status in (301, 302, 303, 307, 308):
            url = urllib.parse.urljoin(url, loc.strip())
            continue
        break
    return chain


def _pivot(r, via_host, target_host, sub, host_score=None):
    """A redirect/wrapper target is the attacker indicator: make it the result's entity and brand, and keep the
    redirector only as 'via'. Never pivot onto a well-known legitimate domain."""
    try:
        if not target_host or _is_legit(_to_ascii(target_host)):
            return
        via_reg = registrable(via_host)
        via_legit = _is_legit(_to_ascii(via_host)) or via_reg in B.URL_SHORTENERS or via_host in B.URL_SHORTENERS
        if not via_legit and host_score is not None and (sub.get("score") or 0) < host_score:
            return
        r.d["entity"] = registrable(target_host)
        r.d["redirect_target"] = target_host
        r.d["via"] = via_host
        owner = _brand_of_legit(_to_ascii(via_host)) if via_legit else None
        if sub.get("brand_match"):
            r.d["brand_match"] = sub["brand_match"]
        elif owner and r.d.get("brand_match") == owner:
            r.d["brand_match"] = None   # the redirector's own brand is not being impersonated
    except Exception:
        log.debug("pivot failed", exc_info=True)


def _redirect_findings(r, chain, host):
    ok = [h for h in chain if h.get("url") and "error" not in h]
    for h in chain:
        if h.get("url"):
            r.ioc("urls", h["url"][:500])
    if not ok:
        return
    final = ok[-1]["url"]
    r.d["final_url"] = final
    fh = urllib.parse.urlsplit(final).hostname or ""
    if fh and registrable(fh) != registrable(host):
        r.add(1, "Redirects to a different domain", f"{len(ok) - 1} hop(s) -> {final[:200]}", 5)
        sub = analyze_domain(fh)
        _merge(r, sub, prefix="Final destination: ", scale=0.8)
        _pivot(r, host, fh, sub)
    if len(ok) >= 4:
        r.add(1, "Long redirect chain", f"{len(ok) - 1} hops", 5)


BRAND_PROTECTION = ("markmonitor", "csc corporate", "cscglobal", "cscdns", "corporation service company", "com laude",
                    "comlaude", "safenames", "brandsight", "authentic web", "nom-iq", "ebrand", "lexsynergy",
                    "gandi corporate", "clarivate", "corsearch", "appdetex", "fairwinds")


def _brand_protection(w, ns):
    blob = " ".join(str(v) for k, v in (w or {}).items()
                    if k in ("registrar", "org", "name_servers", "emails")).lower() + " " + " ".join(map(str, ns)).lower()
    return next((b for b in BRAND_PROTECTION if b in blob), None)


def _deep_domain(d, host, redirects=True):
    """Run WHOIS/DNS/TLS/reputation (+ redirect chain) on `host`; adds findings to result dict d in place."""
    d["deep"] = True
    ascii_h = _to_ascii(_clean_host(host))
    reg = registrable(ascii_h)
    r = _R(d["target"], d["type"])
    r.d = d
    r.points = float(d.get("score", 0))
    r.blocklisted = _has_blocklist(d)
    legit = _is_legit(ascii_h)
    jobs = {}

    def bg(name, fn):
        def run():
            try:
                jobs[name] = fn()
            except Exception as e:
                jobs[name] = {"error": str(e)[:200]}
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t
    if _is_ip(ascii_h):     # IP host: domain WHOIS/DNS are meaningless (and would leak LAN addresses to whois servers)
        ths = [bg("tls", lambda: _tls(ascii_h))]
        jobs["whois"] = {"error": "IP address - no domain WHOIS"}
    else:
        ths = [bg("whois", lambda: _whois(reg)), bg("dns", lambda: _dns(ascii_h, reg)), bg("tls", lambda: _tls(ascii_h))]
    rep = _rep()
    if rep and not _is_ip(ascii_h):
        ths.append(bg("rep", lambda: rep.lookup_domain(ascii_h)))
    if redirects:
        ths.append(bg("redir", lambda: _redirect_chain(f"https://{ascii_h}/")))
    deadline = time.time() + 16
    for t in ths:
        t.join(max(0.1, deadline - time.time()))

    w = jobs.get("whois") or {}
    d["whois"] = w
    age = w.get("age_days")
    if isinstance(age, int):
        if age < 30:
            r.add(4, "Newly registered domain", f"{reg} registered {age} days ago ({w.get('creation_date')})", 45)
        elif age < 180:
            r.add(2, "Young domain", f"registered {age} days ago ({w.get('creation_date')})", 20)
        else:
            r.add(0, "Domain age", f"registered {age // 365} years / {age} days ago")
    else:
        r.add(0, "WHOIS unavailable", w.get("error", "no creation date"))
    if w.get("registrar"):
        r.add(0, "Registrar", w["registrar"])
    look = d.get("lookalike_points") or 0
    if look and not r.blocklisted:
        bp = _brand_protection(w, (jobs.get("dns") or {}).get("ns") or [])
        old = isinstance(age, int) and age >= 3650
        if bp or old:
            cut = look if bp else look * 0.6
            r.points = max(0.0, r.points - cut)
            if bp:
                for f in d["findings"]:
                    if "lookalike" in f["title"].lower():
                        f["severity"] = min(f["severity"], 1)
            r.add(0, "Probable defensive registration",
                  (f"registered via brand-protection provider ({bp})" if bp else "") +
                  (" and " if bp and old else "") + (f"domain is {age // 365} years old" if old else "") +
                  f" - lookalike of '{d.get('brand_match')}' likely owned by the brand itself")

    dn = jobs.get("dns") or {}
    d["dns"] = dn
    for ip in (dn.get("a") or []) + (dn.get("aaaa") or []):
        r.ioc("ips", ip)
    if dn.get("nxdomain"):
        r.add(1, "Domain does not resolve (NXDOMAIN)", reg, 0)
    elif dn and "error" not in dn:
        if not dn.get("mx") and not dn.get("spf"):
            r.add(0, "No MX / SPF records", "domain does not send/receive mail (or is throwaway)")
        if dn.get("mx") and not dn.get("dmarc"):
            r.add(0, "No DMARC policy", f"_dmarc.{reg} missing")

    tl = jobs.get("tls") or {}
    d["tls"] = tl
    if tl.get("verified") is False:
        r.add(2, "TLS certificate failed verification", tl.get("verify_error", ""), 0 if legit else 15)
    if isinstance(tl.get("age_days"), (int, float)) and tl["age_days"] < 3 and not legit:
        r.add(1, "Freshly issued TLS certificate",
              f"issued {tl['age_days']} days ago by {tl.get('issuer', {}).get('organizationName', '?')}", 5)
    if tl.get("issuer"):
        r.add(0, "TLS issuer", f"{tl['issuer'].get('organizationName', '')} {tl['issuer'].get('commonName', '')}".strip())

    rp = jobs.get("rep")
    if isinstance(rp, dict) and "error" not in rp:
        d["reputation"] = rp
        if rp.get("blocklists"):
            r.blocklisted = True
            if not _has_blocklist(d):
                r.add(4, "Domain on threat blocklist", ", ".join(map(str, rp["blocklists"])), 80)
        elif (rp.get("score") or 0) >= 50:
            r.add(3, "Poor reputation", f"reputation risk score {rp['score']}", int(rp["score"]) // 2)

    if redirects:
        ch = jobs.get("redir")
        d["redirects"] = ch if isinstance(ch, list) else [{"error": (ch or {}).get("error", "no response")}]
        if not dn.get("nxdomain"):
            _redirect_findings(r, d["redirects"], ascii_h)
    r.finish()


# ---------------------------------------------------------------- URL analysis
EXEC_EXT = {"exe", "scr", "js", "jse", "hta", "msi", "bat", "cmd", "ps1", "vbs", "vbe", "jar", "apk", "lnk", "dll",
            "wsf", "pif", "cpl", "msc", "reg", "appx", "msix", "dmg", "pkg", "chm", "elf"}
ARCHIVE_EXT = {"zip", "rar", "7z", "iso", "img", "vhd", "vhdx", "gz", "tgz", "cab", "ace", "arj", "xz", "bz2"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppsm", "potm", "sldm", "xlsb"}
HTML_EXT = {"htm", "html", "shtml", "xhtml", "svg", "mht", "mhtml", "xht"}
REDIRECT_PARAMS = {"url", "redirect", "redirect_url", "redirecturl", "redir", "next", "return", "returnurl", "return_url",
                   "returnto", "goto", "dest", "destination", "continue", "target", "rurl", "u", "link", "out", "to",
                   "forward", "q", "r", "location", "jump"}
TRACKER_DOMAINS = {"sendgrid.net", "list-manage.com", "mailchi.mp", "mandrillapp.com", "mailgun.org", "hubspotlinks.com",
                   "hs-sites.com", "mcusercontent.com", "exacttarget.com", "constantcontact.com", "rs6.net",
                   "sparkpostmail.com", "awstrack.me", "klclick.com", "customeriomail.com", "mktomail.com",
                   "createsend1.com", "convertkit-mail.com", "substack.com", "beehiiv.com", "linktr.ee", "cmail19.com",
                   "cmail20.com", "ct.sendgrid.net", "email.mg", "mailjet.com", "sailthru.com", "braze.com"}


def _refang(s):
    s = (s or "").strip().strip("<>\"'")
    s = re.sub(r"(?i)^hxxp", "http", s)
    s = re.sub(r"(?i)^fxp", "ftp", s)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."), ("[:]", ":"),
                 ("[://]", "://"), ("[@]", "@")):
        s = s.replace(a, b)
    return s


def _unwrap(url):
    """Unwrap Outlook SafeLinks / Proofpoint / Google redirect wrappers to get the real destination."""
    try:
        p = urllib.parse.urlsplit(url)
        h = (p.hostname or "").lower()
        qs = urllib.parse.parse_qs(p.query)
        if h.endswith("safelinks.protection.outlook.com") and "url" in qs:
            return qs["url"][0]
        if h in ("www.google.com", "google.com") and p.path == "/url" and ("q" in qs or "url" in qs):
            return (qs.get("q") or qs.get("url"))[0]
        if h.endswith("urldefense.proofpoint.com") and "u" in qs:
            return urllib.parse.unquote(qs["u"][0].replace("-", "%").replace("_", "/"))
        if h.endswith("urldefense.com") and p.path.startswith("/v3/__"):   # Proofpoint v3: /v3/__<url>__;...
            m = re.match(r"/v3/__(.+?)__;", p.path + ("?" + p.query if p.query else "") + "__;")
            if m:
                return m.group(1)
    except Exception:
        pass
    return url


MAX_URL = 4096


def analyze_url(u, deep=False, offline=None):
    if offline:
        deep = False
    t0 = time.perf_counter()
    raw = _refang(u or "")
    orig_len = len(raw)
    raw = raw[:MAX_URL]          # bound CPU: several regexes below are O(n^2) worst case on adversarial input
    r = _R(raw[:2000], "url")
    r.d["url"] = raw[:2000]
    low = raw.lower()
    sm = re.match(r"^([a-z][a-z0-9+.\-]*):", low)
    if sm and sm.group(1) in ("data", "javascript", "vbscript", "blob", "file"):
        r.add(4, f"{sm.group(1)}: URL", "inline/script content URL — used to smuggle phishing pages", 70)
        r.ioc("urls", raw[:300])
        return r.finish(t0)
    url = raw if "://" in raw[:12] else ("http:" + raw if raw.startswith("//") else "http://" + raw)
    try:
        p = urllib.parse.urlsplit(url)
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError as e:
        r.add(2, "Malformed URL", str(e), 20)
        return r.finish(t0)
    if not host:
        r.add(0, "No host in URL", raw[:200])
        d = r.finish(t0)
        d["verdict"] = "unknown"
        return d
    r.d["host"] = host
    r.ioc("urls", url[:500])
    is_ip = _is_ip(host)
    legit = not is_ip and _is_legit(_to_ascii(host))

    if "@" in p.netloc:
        r.add(3, "Credentials / '@' in URL authority", f"browser goes to '{host}', not '{p.netloc.split('@')[0][:80]}'", 35)
    if re.fullmatch(r"\d{8,10}|0x[0-9a-f]{6,8}|(\d+\.){1,2}\d+|(0[0-7]*\.){3}0[0-7]*", host):
        r.add(3, "Obfuscated IP host (decimal/hex/octal)", host, 40)
    elif is_ip:
        try:
            priv = ipaddress.ip_address(host).is_private
        except ValueError:
            priv = False
        r.add(1 if priv else 3, "IP address instead of domain", host, 5 if priv else 30)
        r.ioc("ips", host)
    if "%" in p.netloc:
        r.add(3, "Percent-encoded hostname", p.netloc[:120], 30)
    if p.scheme == "http" and not legit:
        r.add(1, "Unencrypted HTTP", "credentials would be sent in clear text", 8)
    if port and port not in (80, 443, 8080, 8443):
        r.add(2, "Unusual port", str(port), 12)
    elif port in (8080, 8443):
        r.add(1, "Non-default web port", str(port), 5)
    reg = registrable(host)
    if reg in B.URL_SHORTENERS or host in B.URL_SHORTENERS:
        r.add(2, "URL shortener", f"{host} hides the real destination" + ("" if deep else " (run deep analysis to expand)"), 15)
    if len(p.query) > 200 or orig_len > 250:
        r.add(1, "Very long URL / query string", f"{orig_len} chars" + (" (truncated for analysis)" if orig_len > MAX_URL else ""), 6)
    enc = len(re.findall(r"%[0-9a-fA-F]{2}", p.path))
    if enc >= 5 or re.search(r"(?i)%(25)?2e%(25)?2e|%00", url):
        r.add(1, "Heavily encoded characters", f"{enc} percent-escapes in path", 8)
    if p.fragment and re.search(r"[A-Za-z0-9+/=]{24,}|[\w.+-]+@[\w-]+\.", p.fragment):
        r.add(1, "Encoded data / e-mail in fragment", "victim address often passed in #fragment to pre-fill a fake login", 8)
    try:
        qs = urllib.parse.parse_qsl(p.query, keep_blank_values=False)
    except Exception:
        qs = []
    seen_redirect = False
    pivot = None
    wrapped = _unwrap(url) if (reg in ("proofpoint.com", "urldefense.com")) else url
    if wrapped != url and re.match(r"(?i)^https?://", wrapped or ""):   # encoded wrapper target (no fetch)
        qs = [("wrapper", wrapped)] + list(qs)
    for k, v in qs[:50]:
        vv = urllib.parse.unquote(v)[:512]
        if not seen_redirect and k.lower() in REDIRECT_PARAMS | {"wrapper"} and re.match(r"(?i)^(https?:)?//|^www\.", vv):
            seen_redirect = True
            try:
                th = urllib.parse.urlsplit(vv if "//" in vv else "http://" + vv).hostname or ""
            except ValueError:
                th = ""
            if th and registrable(th) != reg:
                r.add(2, "Redirect parameter to another site", f"{k}= -> {th}", 18 if not legit else 10)
                sub = analyze_domain(th)
                _merge(r, sub, prefix="Redirect target: ", scale=0.8)
                r.ioc("urls", vv[:500])
                pivot = (th, sub)
        elif k.lower() in ("email", "e", "mail", "user", "login", "username", "id") and re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", vv):
            r.add(1, "Recipient e-mail embedded in URL", f"parameter '{k}' (personalised phishing link)", 8)
    # file downloads
    last = urllib.parse.unquote(p.path.rsplit("/", 1)[-1]).lower()
    ext = last.rsplit(".", 1)[-1] if "." in last else ""
    if re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.(exe|scr|js|hta|bat|cmd|vbs|lnk)$", last):
        r.add(4, "Double file extension", last[:120], 60)
    elif ext in EXEC_EXT:
        r.add(3, "Executable / script download", last[:120], 35)
    elif ext in ARCHIVE_EXT:
        r.add(2, "Archive / disk-image download", last[:120], 18)
    elif ext in MACRO_EXT:
        r.add(3, "Macro-enabled Office document download", last[:120], 30)
    elif ext in ("svg", "mht", "mhtml", "shtml"):
        r.add(1, f".{ext} file", last[:120], 8)
    if not legit and wrapped == url:   # a wrapper's path is the encoded target, analysed as the redirect target
        pl = urllib.parse.unquote(p.path + "?" + p.query).lower()
        kws = [k for k in ("login", "signin", "verify", "account", "secure", "update", "wallet", "password", "webscr",
                           "auth", "billing", "invoice", "unlock", "recover") if k in pl]
        if kws:
            r.add(1, "Phishing keywords in URL path", ", ".join(kws[:6]), min(15, 5 * len(kws)))
        pb = [b for b in B.BRANDS if len(b) >= 5 and b in pl]
        if pb:
            r.add(2, f"Brand '{pb[0]}' in path of unrelated site", p.path[:120], 20)
            r.d["brand_match"] = pb[0]
        if kws and re.search(r"/(wp-(content|includes|admin)|~[a-z]+|cgi-bin)/", pl):
            r.add(1, "Phishing-kit path pattern", p.path[:120], 8)
        if "/ipfs/" in pl or "/ipns/" in pl or "ipfs" in host:
            r.add(2, "IPFS-hosted content", "common for unremovable phishing pages", 15)

    dres = analyze_ip(host) if is_ip else analyze_domain(host)
    r.d["registrable"] = dres.get("registrable") or reg
    bm = r.d["brand_match"]
    r.d["brand_match"] = None
    _merge(r, dres, keep_info=True, scale=0.5 if is_ip else 1.0)  # IP-host points already counted above
    r.d["brand_match"] = r.d["brand_match"] or bm
    if pivot:
        _pivot(r, host, pivot[0], pivot[1], host_score=dres.get("score") or 0)
    if deep:
        r.d["deep"] = True
        try:
            r.d["redirects"] = _redirect_chain(url)
            _redirect_findings(r, r.d["redirects"], host)
        except Exception as e:
            r.d["redirects"] = [{"error": str(e)[:200]}]
        try:
            tmp = _R(host, "domain").d
            tmp["findings"] = [f for f in r.d["findings"] if "blocklist" in f["title"].lower()]
            if not is_ip:
                tmp["lookalike_points"] = dres.get("lookalike_points") or 0
                tmp["brand_match"] = dres.get("brand_match")
            _deep_domain(tmp, host, redirects=False)
            if any(f["title"] == "Probable defensive registration" for f in tmp["findings"]):
                r.points = max(0.0, r.points - (dres.get("lookalike_points") or 0))
                for f in r.d["findings"]:
                    if "lookalike" in f["title"].lower():
                        f["severity"] = min(f["severity"], 1)
            for k in ("whois", "dns", "tls"):
                r.d[k] = tmp.get(k, {})
            if tmp.get("reputation"):
                r.d["reputation"] = tmp["reputation"]
            known = {(f["title"], f["detail"]) for f in r.d["findings"]}
            tmp["findings"] = [f for f in tmp["findings"] if (f["title"], f["detail"]) not in known]
            _merge(r, tmp, keep_info=True)
        except Exception as e:
            log.exception("deep url")
            r.add(0, "Deep analysis error", str(e))
    return r.finish(t0)


def analyze_ip(ip, deep=False):
    t0 = time.perf_counter()
    ip = _clean_host(ip)
    r = _R(ip, "ip")
    r.d["registrable"] = ip
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        r.add(0, "Invalid IP", ip)
        d = r.finish(t0)
        d["verdict"] = "unknown"
        return d
    r.ioc("ips", ip)
    if a.is_private or a.is_loopback or a.is_link_local:
        r.add(0, "Private / local address", "not routable on the internet")
    rep = _rep()
    if rep:
        try:
            if deep:
                info = rep.lookup_ip(ip, online=bool(_cfg("online_lookups")))
            else:
                info = {"blocklists": list(rep.is_bad_ip(ip) or []), "country": rep.country(ip)}
            r.d["reputation"] = info
            if info.get("blocklists"):
                r.blocklisted = True
                r.add(4, "IP on threat blocklist", ", ".join(map(str, info["blocklists"])), 80)
            sc = int(info.get("score") or 0)
            if sc >= 50 and not info.get("blocklists"):
                r.add(3, "Poor IP reputation", f"risk score {sc}", sc // 2)
            if info.get("org") or info.get("country"):
                r.add(0, "Network owner", f"{info.get('org') or '?'} ({info.get('country') or '?'}) AS{info.get('asn') or '?'}")
            if info.get("rdns"):
                r.add(0, "Reverse DNS", info["rdns"])
            for t in info.get("tags") or []:
                if t in ("tor", "tor_exit", "scanner", "proxy", "vpn", "hosting"):
                    mild = t in ("hosting", "vpn")
                    r.add(1 if mild else 2, f"IP tagged '{t}'", "", 5 if mild else 15)
        except Exception as e:
            r.add(0, "Reputation lookup failed", str(e)[:200])
    if deep:
        r.d["deep"] = True
        try:
            r.d["tls"] = _tls(ip)
            if r.d["tls"].get("san"):
                r.add(0, "TLS certificate names", ", ".join(r.d["tls"]["san"][:8]))
        except Exception:
            pass
    return r.finish(t0)


# ---------------------------------------------------------------- email analysis
URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'\)\]\}]+")
DOMAINISH = re.compile(r"(?i)^(?:https?://)?(?:www\.)?((?:[a-z0-9\-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?$")
URGENCY = ["urgent", "immediately", "action required", "suspended", "suspend", "verify", "unusual activity",
           "unusual sign-in", "locked", "password", "expire", "final notice", "invoice", "payment", "overdue",
           "confirm", "within 24 hours", "within 48 hours", "security alert", "unauthorized", "refund", "winner",
           "prize", "gift card", "wire transfer", "bitcoin", "delivery failed", "parcel", "tax", "reactivate",
           "deactivat", "voicemail", "shared a document", "e-transfer", "claim", "update your", "mailbox full",
           "storage full", "last warning"]
COMMON_WORD_BRANDS = {"chase", "meta", "teams", "steam", "apple", "ups", "cra", "outlook", "discord", "scotia", "office",
                      "prime video", "amazon", "google", "adobe", "td bank"}
FREEMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "aol.com", "icloud.com",
            "proton.me", "protonmail.com", "gmx.com", "gmx.net", "mail.com", "yandex.ru", "yandex.com", "zoho.com", "mail.ru"}


class _HTMLLinks(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.text, self.forms, self.pw_inputs, self._a = [], [], [], 0, None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self._a = [a["href"].strip(), []]
        elif tag == "form":
            self.forms.append(a.get("action", ""))
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.pw_inputs += 1
        elif tag in ("iframe", "script", "embed") and a.get("src"):
            self.links.append((a["src"].strip(), f"<{tag}>"))
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url=(.+)", a.get("content", ""), re.I)
            if m:
                self.links.append((m.group(1).strip("'\" "), "<meta refresh>"))

    def handle_endtag(self, tag):
        if tag == "a" and self._a:
            self.links.append((self._a[0], " ".join("".join(self._a[1]).split())[:200]))
            self._a = None

    def handle_data(self, data):
        if len(self.text) < 20000:
            self.text.append(data)
        if self._a:
            self._a[1].append(data)


MAX_PARTS, MAX_DEPTH, MAX_DECODED = 500, 40, 60 * 1024 * 1024


def _walk_parts(msg):
    """Iterative, bounded replacement for msg.walk(): no RecursionError on deeply nested MIME, at most MAX_PARTS
    leaf parts. -> (leaf parts, reason-if-truncated)."""
    out, stack, seen, why = [], [(msg, 0)], 0, ""
    while stack:
        part, depth = stack.pop()
        seen += 1
        if seen > MAX_PARTS * 4 or len(out) >= MAX_PARTS:
            why = why or f"more than {MAX_PARTS} MIME parts (rest skipped)"
            break
        try:
            multi = part.is_multipart()
        except Exception:
            multi = False
        if not multi:
            out.append(part)
            continue
        if depth >= MAX_DEPTH:
            why = why or f"MIME nesting deeper than {MAX_DEPTH} levels (evasion / parser-attack)"
            continue
        try:
            subs = part.get_payload()
        except Exception:
            subs = []
        if isinstance(subs, list):
            stack.extend((p, depth + 1) for p in reversed(subs[:MAX_PARTS]))
    return out, why


def _addr(h):
    name, addr = parseaddr(str(h or ""))
    addr = addr.lower().strip()
    dom = addr.rsplit("@", 1)[-1].strip(">") if "@" in addr else ""
    return name.strip(), addr, dom


MAX_HDR_BYTES = 256 * 1024
MAX_HDR_FIELDS = 1000
MAX_RECEIVED = 50
# fields the analysis depends on: always kept (bounded count, each <= 8 KB) even past the field/byte caps
KEEP_HEADERS = {b"from": 2, b"reply-to": 2, b"return-path": 2, b"to": 2, b"subject": 2, b"date": 2, b"message-id": 2,
                b"authentication-results": 5, b"arc-authentication-results": 2, b"received-spf": 2,
                b"content-type": 2, b"mime-version": 1, b"content-transfer-encoding": 1, b"content-disposition": 1}


def _cap_headers(raw):
    """Bound header parsing cost: keep at most MAX_RECEIVED Received fields, MAX_HDR_FIELDS fields and
    MAX_HDR_BYTES bytes of header block. Returns (raw, stats) where stats counts what was dropped."""
    m = re.search(rb"\r?\n\r?\n", raw[: 32 * 1024 * 1024])
    end = m.start() if m else len(raw)
    if end <= 64 * 1024 and raw.count(b"\n", 0, end) < 300:
        return raw, None
    head, rest = raw[:end], raw[end:]
    _KEEP_HDRS = {k: v for k, v in KEEP_HEADERS.items()}
    kept, size, fields, n_recv, dropped_recv, dropped = [], 0, 0, 0, 0, 0
    keep_cur = True
    for line in head.splitlines(keepends=True):
        if line[:1] in (b" ", b"\t"):          # continuation of the previous field
            if keep_cur and size + len(line) <= MAX_HDR_BYTES:
                kept.append(line)
                size += len(line)
            continue
        is_recv = line[:9].lower() == b"received:"
        if is_recv:
            n_recv += 1
        name = line.split(b":", 1)[0].strip().lower()
        if name in _KEEP_HDRS and _KEEP_HDRS[name] > 0 and len(line) <= 8192:
            _KEEP_HDRS[name] -= 1
            keep_cur = True
            kept.append(line)
            size += len(line)
            continue
        if (is_recv and n_recv > MAX_RECEIVED) or fields >= MAX_HDR_FIELDS or size + len(line) > MAX_HDR_BYTES:
            keep_cur = False
            if is_recv:
                dropped_recv += 1
            else:
                dropped += 1
            continue
        keep_cur = True
        fields += 1
        kept.append(line)
        size += len(line)
    if not dropped_recv and not dropped:
        return raw, None
    if kept and not kept[-1].endswith(b"\n"):
        kept[-1] += b"\n"
    return b"".join(kept).rstrip(b"\r\n") + rest, {"received_total": n_recv, "received_dropped": dropped_recv,
                                                    "other_dropped": dropped, "header_bytes": end}


def analyze_eml(raw_bytes):
    """Analyze a raw RFC822 message (offline). Returns header/auth/link/attachment analysis; never the body."""
    t0 = time.perf_counter()
    if isinstance(raw_bytes, str):
        raw_bytes = raw_bytes.encode("utf-8", "replace")
    r = _R("", "email")
    try:
        raw_bytes, capped = _cap_headers(raw_bytes or b"")
    except Exception:
        capped = None
    if capped:
        r.add(2, "Oversized header block (truncated for analysis)",
              f"{capped['header_bytes']} bytes, {capped['received_total']} Received fields; dropped "
              f"{capped['received_dropped']} Received + {capped['other_dropped']} other fields — header stuffing", 15)
    try:
        msg = email.message_from_bytes(raw_bytes or b"", policy=policy.default)
    except Exception as e:
        r.add(0, "Could not parse message", str(e)[:200])
        d = r.finish(t0)
        d["verdict"] = "unknown"
        return d

    def hdr(k):
        try:
            v = msg.get(k)
            return str(v) if v is not None else ""
        except Exception:
            try:
                return str(msg.get_all(k, [""])[0])
            except Exception:
                return ""

    def hdr_all(k):
        try:
            return [str(x) for x in (msg.get_all(k) or [])]
        except Exception:
            return []
    subject = " ".join(hdr("Subject").split())
    dn, from_addr, from_dom = _addr(hdr("From"))
    _, reply_addr, reply_dom = _addr(hdr("Reply-To"))
    _, rp_addr, rp_dom = _addr(hdr("Return-Path"))
    headers = {"subject": subject[:300], "from": hdr("From")[:300], "from_addr": from_addr, "display_name": dn[:200],
               "reply_to": reply_addr, "return_path": rp_addr, "to": hdr("To")[:300], "date": hdr("Date")[:80],
               "message_id": hdr("Message-ID").strip()[:300]}
    r.d["headers"] = headers
    r.d["target"] = subject[:120] or from_addr or "(no subject)"
    from_reg = registrable(from_dom) if from_dom else ""
    r.d["registrable"] = from_reg
    if from_dom:
        r.ioc("domains", from_dom)
        sd = analyze_domain(from_dom)
        _merge(r, sd, prefix="Sender domain: ", scale=0.9)
        from_legit = _is_legit(from_dom)
    else:
        r.add(2, "No valid From address", hdr("From")[:200], 15)
        from_legit = False

    # display-name spoofing
    dnl = dn.lower()[:256]
    if dnl:
        for brand, info in B.BRANDS.items():
            hit = next((n for n in info["names"] if re.search(r"(?<![a-z])" + re.escape(n) + r"(?![a-z])", dnl)), None)
            if not hit:
                continue
            legit_doms = set(info["domains"])
            ok = from_reg in legit_doms or from_dom in legit_doms or (brand in ("irs", "cra") and _is_gov(from_dom))
            if not ok and brand in ("microsoft", "office365", "outlook", "onedrive") and from_reg in B.BRANDS["microsoft"]["domains"]:
                ok = True
            if not ok:
                common = hit in COMMON_WORD_BRANDS or len(hit) <= 3
                r.add(2 if common else 4, "Display-name brand impersonation",
                      f"display name '{dn[:80]}' claims '{hit}' but sender is {from_addr or '?'}", 20 if common else 45)
                r.d["brand_match"] = r.d["brand_match"] or brand
            break
        m = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", dnl)
        if m and registrable(m.group(1)) != from_reg:
            r.add(3, "Display name contains a different e-mail address", f"'{dn[:80]}' vs actual {from_addr}", 35)

    # header mismatches
    if reply_dom and from_reg and registrable(reply_dom) != from_reg:
        if reply_dom in FREEMAIL and from_reg not in FREEMAIL:
            r.add(3, "Reply-To goes to free webmail", f"From {from_addr} / Reply-To {reply_addr}", 30)
        else:
            r.add(2, "From / Reply-To domain mismatch", f"From {from_addr} / Reply-To {reply_addr}", 18)
        r.ioc("domains", reply_dom)
    if rp_dom and from_reg and registrable(rp_dom) != from_reg:
        r.add(1, "Return-Path domain differs from From", f"{rp_addr} (common with mailing services)", 4)

    # authentication results (top-most header is added by the receiving server)
    auth = {"spf": None, "dkim": None, "dmarc": None, "raw": ""}
    ars = hdr_all("Authentication-Results") or hdr_all("ARC-Authentication-Results")[:1]
    if ars:
        top = " ".join(ars[0].split())
        auth["raw"] = top[:600]
        for mech in ("spf", "dkim", "dmarc"):
            m = re.search(rf"\b{mech}=([a-z]+)", top, re.I)
            if m:
                auth[mech] = m.group(1).lower()
    rspf = hdr("Received-SPF")
    if rspf and not auth["spf"]:
        auth["spf"] = rspf.split()[0].lower() if rspf.split() else None
    r.d["auth"] = auth
    if auth["dmarc"] in ("fail", "reject", "quarantine"):
        r.add(3, "DMARC failed", "sender domain policy check failed — possible spoofing", 35)
    if auth["spf"] in ("fail", "permerror"):
        r.add(2, "SPF failed", f"sending server not authorized for {rp_dom or from_dom}", 20)
    elif auth["spf"] == "softfail":
        r.add(1, "SPF softfail", "", 10)
    if auth["dkim"] in ("fail", "permerror"):
        r.add(2, "DKIM signature failed", "", 15)
    if ars and all(auth[k] in (None, "none", "neutral") for k in ("spf", "dkim", "dmarc")):
        r.add(1, "No sender authentication", "no SPF/DKIM/DMARC pass", 8)
    if not ars and not rspf:
        r.add(0, "No Authentication-Results header", "cannot verify SPF/DKIM/DMARC")
    if all(auth[k] == "pass" for k in ("spf", "dkim", "dmarc")):
        r.add(0, "SPF, DKIM and DMARC pass", f"authenticated as {from_reg}")

    # received chain
    hops = []
    for rv in hdr_all("Received")[:30]:
        s = " ".join(rv.split())
        fm = re.search(r"\bfrom\s+(\S+)", s, re.I)
        bm = re.search(r"\bby\s+(\S+)", s, re.I)
        ipm = re.search(r"\[(?:IPv6:)?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,39})\]", s) or \
            re.search(r"\(((?:\d{1,3}\.){3}\d{1,3})\)", s)
        hops.append({"from": fm.group(1)[:120] if fm else None, "by": bm.group(1)[:120] if bm else None,
                     "ip": ipm.group(1) if ipm else None, "date": s.rsplit(";", 1)[-1].strip()[:60] if ";" in s else None})
    hops.reverse()
    r.d["received"] = hops
    pub_ips = []
    for h in hops:
        try:
            a = ipaddress.ip_address(h.get("ip") or "")
            if not (a.is_private or a.is_loopback or a.is_link_local):
                pub_ips.append(str(a))
                r.ioc("ips", str(a))
        except ValueError:
            pass
    rep = _rep()
    if rep and pub_ips:
        try:
            bl = rep.is_bad_ip(pub_ips[0]) or []
            if bl:
                r.add(3, "Originating IP on blocklist", f"{pub_ips[0]}: {', '.join(bl)}", 30)
        except Exception:
            pass
    if len(hops) > 12:
        r.add(1, "Unusually long Received chain", f"{len(hops)} hops", 5)

    # bodies, links, attachments
    texts, links, atts, forms, pw = [], [], [], [], 0
    parts, truncated = _walk_parts(msg)
    if truncated:
        r.add(2, "Abnormal MIME structure", truncated, 15)
    total_bytes = 0
    for part in parts:
        try:
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            fn = part.get_filename()
            disp = (part.get_content_disposition() or "").lower()
            if fn or disp == "attachment" or not (ctype.startswith("text/") or ctype == "message/rfc822"):
                payload = part.get_payload(decode=True) or b""
                if not isinstance(payload, bytes):
                    payload = bytes(str(payload), "utf-8", "replace")
                total_bytes += len(payload)
                if total_bytes > MAX_DECODED:
                    r.add(1, "Very large message", "decoded content beyond 60 MB not analysed", 0)
                    break
                if len(atts) < 50:
                    atts.append(_attachment(r, fn or "(unnamed)", ctype, payload))
                if (fn or "").lower().endswith((".htm", ".html", ".svg", ".shtml", ".xhtml")):
                    hp = _HTMLLinks()
                    try:
                        hp.feed(payload[:2_000_000].decode("utf-8", "replace"))
                    except Exception:
                        pass
                    links += [(u, "[attachment] " + t) for u, t in hp.links]
                    forms += hp.forms
                    pw += hp.pw_inputs
                continue
            try:
                body = part.get_content()
            except Exception:
                body = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            if not isinstance(body, str):
                continue
            body = body[:2_000_000]
            if ctype == "text/html":
                hp = _HTMLLinks()
                try:
                    hp.feed(body)
                except Exception:
                    pass
                links += hp.links
                forms += hp.forms
                pw += hp.pw_inputs
                txt = " ".join(hp.text)
                texts.append(txt)
                links += [(u, "") for u in URL_RE.findall(txt)]
            else:
                texts.append(body)
                links += [(u, "") for u in URL_RE.findall(body)]
        except Exception as e:
            log.debug("part error %s", e)
    r.d["attachments"] = atts
    if pw or forms:
        r.add(3 if pw else 2, "HTML form in message",
              f"{len(forms)} form(s), {pw} password field(s) — credential harvesting", 35 if pw else 15)

    # urgency language
    sl = subject.lower()
    sub_hits = [k for k in URGENCY if k in sl]
    if sub_hits:
        r.add(2 if len(sub_hits) >= 2 else 1, "Urgency / lure language in subject", ", ".join(sub_hits[:5]),
              min(20, 8 * len(sub_hits)))
    bt = " ".join(texts).lower()[:300_000]
    body_hits = [k for k in URGENCY if k in bt]
    if len(body_hits) >= 3:
        r.add(1, "Pressure language in body", ", ".join(body_hits[:8]), min(15, 3 * len(body_hits)))

    # links
    seen, url_results, max_url, mism = set(), [], 0, 0
    for href, text in links[:2000]:
        href = (href or "").strip()
        if not href or href.lower().startswith(("mailto:", "tel:", "cid:", "#", "sms:")):
            continue
        real = _unwrap(href)
        if real.lower().startswith("www."):
            real = "http://" + real
        real = real.rstrip(".,;:!?")
        try:
            hh = urllib.parse.urlsplit(real).hostname if "://" in real else None
        except ValueError:
            hh = None
        tm = DOMAINISH.match(text.strip()) if text and not text.startswith(("<", "[")) else None
        if tm and hh and real.lower().startswith(("http://", "https://")) and mism < 10:
            shown = tm.group(1).lower()
            if registrable(shown) != registrable(hh):
                mism += 1
                tracker = registrable(hh) in TRACKER_DOMAINS
                r.add(1 if tracker else 3, "Link text does not match destination",
                      f"shows '{shown}' but links to '{hh}'" + (" (mail tracking service)" if tracker else ""),
                      3 if tracker else 35)
        key = real[:500]
        if key in seen or len(url_results) >= 40:
            continue
        seen.add(key)
        try:
            ur = analyze_url(real)
        except Exception as e:
            log.debug("url analyze %s", e)
            continue
        max_url = max(max_url, ur["score"])
        url_results.append({"url": real[:500], "text": text[:120], "verdict": ur["verdict"], "score": ur["score"],
                            "findings": [f for f in ur["findings"] if f["severity"] > 0][:3]})
        for k in ("domains", "ips"):
            for v in ur["iocs"].get(k, []):
                r.ioc(k, v)
        r.ioc("urls", real[:500])
        if ur["verdict"] == "malicious":
            top = next((f["title"] for f in ur["findings"] if f["severity"] > 0), "")
            r.add(4 if ur["score"] >= 90 else 3, "Malicious link", f"{real[:200]} — {top}", 0)
            if _has_blocklist(ur):
                r.blocklisted = True
        if not r.d["brand_match"] and ur.get("brand_match") and ur["verdict"] != "likely_safe":
            r.d["brand_match"] = ur["brand_match"]
    url_results.sort(key=lambda x: -x["score"])
    r.d["urls"] = url_results
    if url_results:
        r.points += max_url * 0.8
        nsus = sum(1 for u in url_results if u["verdict"] != "likely_safe")
        if nsus >= 2:
            r.points += 8
        r.add(0, "Links found", f"{len(url_results)} unique URL(s), {nsus} suspicious/malicious")
    if from_legit and auth["dmarc"] == "pass" and r.points < 60 and not r.blocklisted:
        r.points *= 0.5  # authenticated mail from a known brand domain: damp heuristic noise
    r.d["entity"] = _email_entity(url_results, reply_dom, from_reg, from_dom, from_legit, from_addr)
    return r.finish(t0)


def _email_entity(url_results, reply_dom, from_reg, from_dom, from_legit, from_addr):
    """What an alert about this message should point at: the worst link's domain, else a mismatched Reply-To
    domain, else the sender domain unless it is a (likely spoofed) well-known brand domain."""
    bad = [u for u in url_results if u.get("verdict") in ("malicious", "suspicious")]
    if bad:
        try:
            h = urllib.parse.urlsplit(bad[0]["url"]).hostname or ""
            if h:
                return registrable(h)
        except ValueError:
            pass
    if reply_dom and registrable(reply_dom) != from_reg and not _is_legit(reply_dom):
        return registrable(reply_dom)
    if from_reg and not from_legit:
        return from_reg
    return from_addr or from_reg or ""


def _attachment(r, name, ctype, payload):
    name = str(name or "")[:255]
    nm = name.lower().strip()
    exts = re.findall(r"\.([a-z0-9]{1,5})(?=\.|$)", nm)
    ext = exts[-1] if exts else ""
    reasons, risk = [], 0
    if ext in EXEC_EXT or (ext in ("com", "sh") and len(exts) >= 2):
        reasons.append(f"executable/script .{ext}")
        risk = 4
    if len(exts) >= 2 and exts[-2] in ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "rtf") and \
            (ext in EXEC_EXT or ext in ARCHIVE_EXT or ext in HTML_EXT):
        reasons.append("double extension")
        risk = 4
    if re.search(r"\s{5,}\.[a-z0-9]+$|[\u202e\u200f]", name):
        reasons.append("hidden extension trick (spaces / RTL override)")
        risk = 4
    if ext in MACRO_EXT:
        reasons.append("macro-enabled Office file")
        risk = max(risk, 3)
    if ext in HTML_EXT:
        reasons.append("HTML/SVG attachment (credential page / HTML smuggling)")
        risk = max(risk, 3)
    if ext in ARCHIVE_EXT:
        reasons.append("archive / disk image (can hide executables)")
        risk = max(risk, 2)
    if ext in ("one", "onepkg", "xll", "iqy", "slk", "url", "website", "settingcontent-ms") or nm.endswith(".library-ms"):
        reasons.append(f".{ext} type abused by malware")
        risk = max(risk, 3)
    head = payload[:8]
    if head.startswith(b"MZ"):
        reasons.append("Windows executable content (MZ header)")
        risk = 4
    elif head.startswith(b"\x7fELF"):
        reasons.append("ELF executable content")
        risk = 4
    if head.startswith(b"\xd0\xcf\x11\xe0") and (b"_VBA_PROJECT" in payload or b"VBA" in payload or b"Macros" in payload):
        reasons.append("OLE document with VBA macros")
        risk = max(risk, 3)
    if head.startswith(b"PK") and b"vbaProject.bin" in payload:
        reasons.append("OOXML document with vbaProject.bin (macros)")
        risk = max(risk, 3)
    if head.startswith(b"%PDF") and re.search(rb"/(JavaScript|JS|OpenAction|Launch|EmbeddedFile)\b", payload[:5_000_000]):
        reasons.append("PDF with JavaScript / auto-action / embedded file")
        risk = max(risk, 2)
    if ext == "pdf" and payload and not head.startswith(b"%PDF"):
        reasons.append("claims PDF but content is not a PDF")
        risk = max(risk, 3)
    sha = hashlib.sha256(payload).hexdigest()
    if risk:
        r.add(risk, "Risky attachment", f"{name[:120]}: {'; '.join(reasons)} (sha256 {sha[:16]}…)", {2: 20, 3: 40, 4: 60}[risk])
    if sha:
        r.d.setdefault("iocs", {}).setdefault("hashes", [])
        if len(r.d["iocs"]["hashes"]) < 50:
            r.d["iocs"]["hashes"].append(sha)
    return {"name": name[:200], "content_type": ctype, "size": len(payload), "sha256": sha, "risk": risk, "reasons": reasons}


# ---------------------------------------------------------------- dispatch
def detect_type(t):
    t = _refang(t)
    s = t.strip("[]")
    if _is_ip(s):
        return "ip", s
    if re.match(r"(?i)^(data|javascript|vbscript|file):", t) or "://" in t or "/" in t or "?" in t:
        return "url", t
    if "@" in t and re.match(r"^[^@\s]+@[\w.\-]+$", t):
        return "email_address", t
    return "domain", t


def analyze_target(text, deep=False):
    typ, t = detect_type(text or "")
    if typ == "ip":
        return analyze_ip(t, deep)
    if typ == "url":
        return analyze_url(t, deep)
    if typ == "email_address":
        res = analyze_domain(t.rsplit("@", 1)[1], deep)
        res["email_address"] = t
        res["target"] = t
        return res
    return analyze_domain(t, deep)


# ---------------------------------------------------------------- persistence + blueprint
SEV = {"malicious": 3, "suspicious": 2}
RULE_ID = "phishing_analysis"
RULE_META = {"id": RULE_ID, "name": "Phishing analysis", "mitre": "T1566", "mitre_name": "Phishing",
             "description": "Analyst lookup or mailbox scan rated a URL / domain / e-mail malicious. Manual lookups are "
                            "low severity unless this host has already resolved or connected to the indicator."}


def _rule_enabled():
    """Honour Settings > Detection rules if detectors.rules registers phishing_analysis (default: enabled)."""
    try:
        from detectors import rules
        r = getattr(rules, "RULES", {}).get(RULE_ID)
        if r is not None:
            return bool(r.get("enabled", True))
    except Exception:
        pass
    try:
        from core import db
        st = db.kv_get("detect", "rules_enabled") or {}
        return bool(st.get(RULE_ID, True))
    except Exception:
        return True


def _mitre_for(res):
    if res.get("type") == "email":
        if any(a.get("risk", 0) >= 3 for a in res.get("attachments", [])):
            return "T1566.001", "Phishing: Spearphishing Attachment"
        if any(u.get("verdict") != "likely_safe" for u in res.get("urls", [])):
            return "T1566.002", "Phishing: Spearphishing Link"
        return "T1566", "Phishing"
    if res.get("type") in ("url", "domain"):
        return "T1566.002", "Phishing: Spearphishing Link"
    return "T1566", "Phishing"


def _alert_entity(res):
    """Attacker-controlled indicator for alerts: explicit entity, else registrable; never a well-known legit domain
    when a non-legit indicator exists (e.g. wrapper/redirect URLs)."""
    ent = res.get("entity") or res.get("registrable") or str(res.get("target") or "")
    if ent and "@" not in ent and not _is_ip(ent) and _is_legit(ent) and res.get("verdict") != "likely_safe":
        for dmn in res.get("iocs", {}).get("domains", []):
            if not _is_legit(_to_ascii(dmn)):
                return registrable(dmn)
    return ent


def _host_contacted(ent):
    """Ids of real host events (DNS / connections) that touched this indicator; [] if none."""
    if not ent or "@" in ent:
        return []
    try:
        from core import db
        evs = db.query_events(ip=ent, limit=20, include_noise=True) if _is_ip(ent) else \
            db.query_events(domain=ent, limit=50, include_noise=True)
        out = []
        for e in evs:
            if e.get("source") in ("phish", "mailbox", "detector"):
                continue
            d = (e.get("domain") or "").lower()
            if _is_ip(ent) or d == ent or d.endswith("." + ent):
                out.append(e["id"])
        return out[:20]
    except Exception:
        return []


def record(res, source="phish", extra=None, alert=True):
    """Store a phish_scan event for result `res`; raise an alert if malicious. Returns (event_id, alert_id).
    Severity reflects impact on this host: a manual lookup (source 'phish') of a malicious indicator raises only a
    low (1) 'analyst lookup' alert, escalated to high (3) if this host already resolved/connected to it.
    Malicious mail found in the local mailbox (source 'mailbox') is high (3)."""
    from core import db
    manual = source == "phish"
    ent = _alert_entity(res)
    verdict = res.get("verdict")
    contacted = _host_contacted(ent) if (verdict in SEV and manual) else []
    if manual:
        sev = (3 if contacted else 1) if verdict == "malicious" else (1 if verdict == "suspicious" else 0)
    else:
        sev = SEV.get(verdict, 0)
    top = [f for f in res.get("findings", []) if f["severity"] > 0][:8]
    data = {"target": res.get("target"), "type": res.get("type"), "verdict": verdict, "score": res.get("score"),
            "registrable": res.get("registrable"), "brand_match": res.get("brand_match"), "findings": top,
            "deep": res.get("deep", False), "entity": ent, "via": res.get("via"), "origin": "manual" if manual else source,
            "host_contacted": bool(contacted)}
    if res.get("type") == "email":
        h = res.get("headers", {})
        data["subject"] = h.get("subject")
        data["from"] = h.get("from_addr")
    data.update(extra or {})
    is_ip = res.get("type") == "ip"
    dom = None if (is_ip or not ent or "@" in ent or _is_ip(ent)) else ent
    ev = db.insert_event(source, "phish_scan", severity=sev, domain=dom,
                         dst_ip=(ent if _is_ip(ent) else res.get("target")) if is_ip else None,
                         summary=f"{res.get('type')} {str(res.get('target'))[:120]}: {verdict} ({res.get('score')})",
                         data=data)
    aid = None
    if alert and verdict == "malicious" and _rule_enabled():
        mitre, mitre_name = _mitre_for(res)
        if manual:
            title = (f"Host contacted malicious indicator {ent}" if contacted
                     else f"Analyst lookup: {str(ent or res.get('target'))[:100]} is malicious")
        else:
            title = f"Phishing e-mail: {str(res.get('target'))[:100]}"
        aid = db.raise_alert(RULE_ID, sev, title, entity=ent,
                             description="; ".join(f"{f['title']}: {f['detail']}" for f in top[:4])[:1000],
                             event_ids=[ev["id"]] + contacted,
                             data={"mitre": mitre, "mitre_name": mitre_name, "rule_name": RULE_META["name"],
                                   "origin": data["origin"], "host_contacted": bool(contacted),
                                   "evidence": {"target": str(res.get("target"))[:300], "type": res.get("type"),
                                                "entity": ent, "via": res.get("via"), "score": res.get("score"),
                                                "brand_match": res.get("brand_match"), "source": source,
                                                "findings": top[:5]},
                                   "score": res.get("score"), "type": res.get("type"),
                                   "brand_match": res.get("brand_match"), "source": source})
    return ev["id"], aid


def status():
    libs = []
    for m in ("whois", "dns.resolver"):
        try:
            __import__(m)
            libs.append(m.split(".")[0])
        except Exception:
            pass
    return {"ok": True, "detail": f"offline analyzer ready; deep libs: {', '.join(libs) or 'none'}; cache {len(_cache)}"}


try:
    from flask import Blueprint, jsonify, request
    bp = Blueprint("phish", __name__)

    @bp.post("/analyze")
    def _api_analyze():
        try:
            f = request.files.get("eml")
            if f:
                raw = f.read(25 * 1024 * 1024 + 1)
                if len(raw) > 25 * 1024 * 1024:
                    return jsonify(error="file too large (25 MB max)"), 400
                res = analyze_eml(raw)
                res["filename"] = f.filename
            else:
                j = request.get_json(silent=True) or {}
                tgt = str(j.get("target") or request.form.get("target") or "").strip()
                if not tgt or len(tgt) > 8000:
                    return jsonify(error="target required"), 400
                deep = str(j.get("deep", request.form.get("deep", ""))).lower() in ("1", "true", "yes", "on")
                res = analyze_target(tgt, deep)
            try:
                res["event_id"], res["alert_id"] = record(res)
            except Exception as e:
                log.exception("record")
                res["record_error"] = str(e)
            return jsonify(res)
        except Exception as e:
            log.exception("analyze")
            return jsonify(error=str(e)), 500

    @bp.get("/history")
    def _api_history():
        from core import db
        lim = max(1, min(request.args.get("limit", 50, type=int) or 50, 1000))
        src = request.args.get("source", "phish")
        evs = db.query_events(source=None if src == "all" else src, kind="phish_scan", limit=lim, include_noise=True)
        out = []
        for e in evs:
            d = e.get("data") or {}
            out.append({"id": e["id"], "ts": e["ts"], "source": e["source"], "severity": e.get("severity"),
                        "target": d.get("target"), "type": d.get("type"), "verdict": d.get("verdict"),
                        "score": d.get("score"), "registrable": d.get("registrable"), "brand_match": d.get("brand_match"),
                        "findings": (d.get("findings") or [])[:5], "subject": d.get("subject"), "from": d.get("from")})
        return jsonify(out)
except ImportError:  # flask missing: analyzer functions remain usable
    pass
