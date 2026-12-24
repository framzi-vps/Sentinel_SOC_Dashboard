"""W5 intel tests — fully OFFLINE. Run: .venv/bin/python tests/test_intel.py  (or python -m unittest tests.test_intel)

Every test runs with the network blocked (socket connect/getaddrinfo/gethostbyaddr raise and are recorded), a
temp DB, and a temp intel dir holding small synthetic fixture feeds + a tiny DB-IP-format country CSV.
Nothing is downloaded and data/intel/ + data/soc.db are never touched.
"""
import gzip, json, os, shutil, socket, sys, tempfile, time, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from core import config, db
from intel import reputation as R

FIXTURES = {
    "feodo": "# Feodo\n203.0.113.250\n45.33.32.156\n10.0.0.5\n",           # 10.0.0.5 private -> dropped
    "spamhaus_drop": "45.12.0.0/22 ; SBL1\n8.0.0.0/7 ; too broad\n198.18.0.0/15 ; reserved\n",
    "spamhaus_dropv6": "2a0b:1234::/32 ; SBL2\n",
    "firehol_level1": "0.0.0.0/8\n10.0.0.0/8\n192.168.0.0/16\n91.200.12.0/22\n",
    "et_compromised": "185.100.87.1\n", "ipsum_l3": "185.100.87.1\n", "cins_badguys": "185.100.87.2\n",
    "urlhaus": "0.0.0.0 evil-malware.example.net\n0.0.0.0 r2.dev\n",
    "openphish": "https://login-paypa1.example.org/x\nhttps://docs.google.com/forms/d/abc\n",
    "certpl_phish": "btc-solham.live\nanthropic.com\nevil-thing.r2.dev\ncom\n",
    "tor_exit": "185.220.101.98\n",
}
COUNTRY_CSV = "0.0.0.0,0.255.255.255,ZZ\n1.1.1.0,1.1.1.255,AU\n8.8.8.0,8.8.8.255,US\n45.12.0.0,45.12.3.255,NL\n" \
              "2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,US\n"


class NetBlocked(AssertionError):
    pass


class IntelTest(unittest.TestCase):
    def setUp(self):
        self.net = []
        self._orig = {"connect": socket.socket.connect, "getaddrinfo": socket.getaddrinfo,
                      "gethostbyaddr": socket.gethostbyaddr, "create_connection": socket.create_connection}

        def block(kind):
            def f(*a, **k):
                self.net.append((kind, a[1:] if kind == "connect" else a))
                raise NetBlocked(f"network blocked in tests: {kind} {a!r}")
            return f
        socket.socket.connect = block("connect"); socket.getaddrinfo = block("getaddrinfo")
        socket.gethostbyaddr = block("gethostbyaddr"); socket.create_connection = block("create_connection")
        # temp DB (fresh thread-local connection) + temp intel dir with fixtures
        self.tmp = tempfile.mkdtemp()
        self._db = (db.DB_PATH, getattr(db._local, "c", None)); db._local.c = None
        db.DB_PATH = os.path.join(self.tmp, "t.db"); db.init()
        self._dir = R.DIR; R.DIR = os.path.join(self.tmp, "intel"); os.makedirs(R.DIR)
        for n, body in FIXTURES.items():
            with open(os.path.join(R.DIR, n + ".txt"), "w") as f: f.write(body)
        with gzip.open(os.path.join(R.DIR, "dbip-country-lite.csv.gz"), "wt") as g: g.write(COUNTRY_CSV)
        self._cfg = config.get
        self.cfg = {"feed_updates": False, "online_lookups": False, "api_keys": {"abuseipdb": "", "virustotal": ""}}
        config.get = lambda k, d=None: self.cfg.get(k, d) if k in self.cfg else self._cfg(k, d)
        R._mem_cache.clear(); R._feed_state.clear(); R._fc_window[:] = [0.0, 0]
        R._initial_load()

    def tearDown(self):
        socket.socket.connect = self._orig["connect"]; socket.getaddrinfo = self._orig["getaddrinfo"]
        socket.gethostbyaddr = self._orig["gethostbyaddr"]; socket.create_connection = self._orig["create_connection"]
        config.get = self._cfg
        c = getattr(db._local, "c", None)
        if c: c.close()
        db.DB_PATH, db._local.c = self._db
        R.DIR = self._dir; R._mem_cache.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---------------------------------------------------------------- offline lookups on fixtures
    def test_offline_lookups(self):
        self.assertEqual(R.is_bad_ip("203.0.113.250"), [])           # TEST-NET range is excluded as reserved
        self.assertIn("feodo", R.is_bad_ip("45.33.32.156"))
        self.assertEqual(R.is_bad_ip("10.0.0.5"), [])
        self.assertEqual(R.is_bad_ip("127.0.0.1"), []); self.assertEqual(R.is_bad_ip("garbage"), [])
        self.assertIn("spamhaus_drop", R.is_bad_ip("45.12.1.7"))
        self.assertEqual(R.is_bad_ip("8.8.8.8"), [])                  # 8.0.0.0/7 over-broad -> ignored
        self.assertIn("spamhaus_dropv6", R.is_bad_ip("2a0b:1234::1"))
        self.assertIn("firehol_level1", R.is_bad_ip("91.200.13.1"))
        self.assertEqual(R.is_bad_ip("192.168.1.1"), [])
        self.assertEqual(sorted(R.is_bad_ip("185.100.87.1")), ["et_compromised", "ipsum_l3"])
        self.assertTrue(R.is_tor("185.220.101.98")); self.assertFalse(R.is_tor("8.8.8.8"))
        self.assertEqual(R.is_bad_domain("a.evil-malware.example.net"), ["urlhaus"])
        self.assertEqual(R.is_bad_domain("sub.btc-solham.live"), ["certpl_phish"])
        self.assertEqual(R.is_bad_domain("anthropic.com"), []); self.assertEqual(R.is_bad_domain("docs.google.com"), [])
        self.assertEqual(R.is_bad_domain("foo.r2.dev"), [])           # bare hosting suffix never listed
        self.assertEqual(R.is_bad_domain("evil-thing.r2.dev"), ["certpl_phish"])
        self.assertIn("openphish", R.is_bad_url("https://login-paypa1.example.org/x"))
        self.assertEqual(R.country("8.8.8.8"), "US"); self.assertEqual(R.country("1.1.1.1"), "AU")
        self.assertEqual(R.country("::ffff:8.8.8.8"), "US"); self.assertEqual(R.country("2001:4860:4860::8888"), "US")
        self.assertIsNone(R.country("192.168.1.1")); self.assertIsNone(R.country("garbage"))
        self.assertTrue(R.status()["country_db"])
        self.assertEqual(self.net, [])

    def test_speed(self):
        ips = ["8.8.8.8", "45.12.1.7", "185.220.101.98", "2a0b:1234::1", "1.2.3.4"] * 2000
        t = time.perf_counter()
        for i in ips: R.is_bad_ip(i)
        self.assertLess((time.perf_counter() - t) / len(ips), 1e-3)

    # ---------------------------------------------------------------- A2-01: downloads gated, tests offline
    def test_refresh_never_downloads_when_feed_updates_off(self):
        old = time.time() - 30 * 86400                                 # every cached file looks stale
        for f in os.listdir(R.DIR): os.utime(os.path.join(R.DIR, f), (old, old))
        calls = []
        orig = R.urllib.request.urlopen
        R.urllib.request.urlopen = lambda *a, **k: calls.append(a) or (_ for _ in ()).throw(NetBlocked("urlopen"))
        try:
            R._refresh_feeds(force=True)
            self.assertFalse(R._download_country(force=True))
            with self.assertRaises(PermissionError): R._download("https://example.invalid/x", os.path.join(self.tmp, "x"))
        finally:
            R.urllib.request.urlopen = orig
        self.assertEqual(calls, []); self.assertEqual(self.net, [])
        self.assertTrue(R._feed_state["feodo"]["ok"])                  # stale cache still in use

    def test_refresh_endpoint_403_when_offline(self):
        c = self._client()
        r = c.post("/api/intel/feeds/refresh"); self.assertEqual(r.status_code, 403)
        j = c.get("/api/intel/feeds").get_json()
        self.assertFalse(j["feed_updates"])
        self.assertEqual({f["name"]: f["provenance"] for f in j["feeds"]}["urlhaus"], "mirror")
        self.assertEqual(self.net, [])

    def test_update_rejected_when_feed_shrinks(self):     # A1-23 sanity check (mocked download)
        self.cfg["feed_updates"] = True
        with open(R._path("certpl_phish"), "w") as f: f.write("".join(f"bad{i}.example.net\n" for i in range(200)))
        R._load_feed("certpl_phish")
        orig = R._download

        def fake(url, dest, **k):
            with open(dest, "w") as f: f.write("only-one.example.net\n" if "cert.pl" in url else "")
            return 10
        R._download = lambda url, dest, **k: fake(url, dest) if "cert.pl" in url else (_ for _ in ()).throw(IOError("skip"))
        try:
            R._refresh_feeds(force=True)
        finally:
            R._download = orig
        st = R._feed_state["certpl_phish"]
        self.assertIn("update rejected", st["error"]); self.assertEqual(st["entries"], 200)
        self.assertEqual(R.is_bad_domain("bad5.example.net"), ["certpl_phish"])
        self.assertFalse(os.path.exists(R._path("certpl_phish") + ".new"))

    # ---------------------------------------------------------------- privacy gates (mocked network)
    def test_lookup_ip_rdns_and_contact_disclosure(self):
        sent = []
        socket.gethostbyaddr = lambda ip: sent.append(ip) or ("host.example.net", [], [ip])
        socket.getaddrinfo = lambda n, *a, **k: sent.append(n) or [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("45.33.32.156", 0))]
        r = R.lookup_ip("45.33.32.156")
        self.assertEqual(r["rdns"], "host.example.net"); self.assertEqual(sent, ["45.33.32.156", "host.example.net"])
        self.assertIs(r["rdns_verified"], True); sent.remove("host.example.net")
        self.assertTrue(any("PTR" in x for x in r["sources"]["contacted"]))
        self.assertTrue({"ip", "is_private", "rdns", "asn", "org", "country", "blocklists", "score", "tags",
                         "sources"} <= set(r))
        self.assertGreaterEqual(r["score"], 70)
        r2 = R.lookup_ip("45.33.32.156"); self.assertEqual(sent, ["45.33.32.156"])      # cached: no new query
        self.assertEqual(r2["sources"]["contacted"], [])
        r3 = R.lookup_ip("1.1.1.1", rdns=False); self.assertIsNone(r3["rdns"]); self.assertEqual(sent, ["45.33.32.156"])
        self.assertEqual(r3["sources"]["contacted"], [])
        c = self._client()
        self.assertEqual(c.get("/api/intel/ip/1.0.0.1?rdns=0").status_code, 200); self.assertEqual(sent, ["45.33.32.156"])

    # ---------------------------------------------------------------- A1-18: forward-confirmed rDNS
    def _dns(self, ptr, fwd):
        """ptr: ip -> name; fwd: name -> [ips] (missing name -> NXDOMAIN). Records every query."""
        q = []
        def gha(ip):
            q.append(("ptr", ip))
            if ip not in ptr: raise socket.herror(1, "Unknown host")
            return (ptr[ip], [], [ip])
        def gai(name, *a, **k):
            q.append(("fwd", name))
            if name not in fwd: raise socket.gaierror(-2, "Name or service not known")
            return [(socket.AF_INET6 if ":" in i else socket.AF_INET, socket.SOCK_STREAM, 6, "", (i, 0)) for i in fwd[name]]
        socket.gethostbyaddr, socket.getaddrinfo = gha, gai
        return q

    def test_fcrdns_verified(self):
        q = self._dns({"45.83.64.1": "scanner-07.ch1.census.shodan.io"},
                      {"scanner-07.ch1.census.shodan.io": ["45.83.64.1", "45.83.64.2"]})
        r = R.lookup_ip("45.83.64.1")
        self.assertIs(r["rdns_verified"], True)
        self.assertTrue(any("forward lookup" in x for x in r["sources"]["contacted"]))
        n = len(q); r2 = R.lookup_ip("45.83.64.1"); self.assertEqual(len(q), n)     # cached: no new queries
        self.assertIs(r2["rdns_verified"], True); self.assertEqual(r2["sources"]["contacted"], [])
        from detectors import botfilter
        self.assertEqual(botfilter.known_scanner(r), "shodan.io")

    def test_fcrdns_mismatch_and_nxdomain_not_verified(self):
        self._dns({"185.220.1.5": "scanner.census.shodan.io", "185.220.1.6": "x.shodan.io"},
                  {"scanner.census.shodan.io": ["45.83.64.9"]})     # forward points elsewhere / NXDOMAIN
        from detectors import botfilter
        for ip in ("185.220.1.5", "185.220.1.6"):
            R._mem_cache.clear()
            r = R.lookup_ip(ip)
            self.assertIs(r["rdns_verified"], False, ip); self.assertEqual(botfilter.known_scanner(r), "", ip)

    def test_fcrdns_off_when_rdns_disabled_and_rate_capped(self):
        q = self._dns({"45.83.64.1": "a.shodan.io"}, {"a.shodan.io": ["45.83.64.1"]})
        r = R.lookup_ip("45.83.64.1", rdns=False)
        self.assertNotIn("rdns_verified", r); self.assertEqual(q, [])
        self.assertFalse(R._fcrdns("45.83.64.1", "bad name!"))                         # invalid name: no query
        self.assertFalse(R._fcrdns("45.83.64.1", "a" * 300 + ".io")); self.assertEqual(q, [])
        R._fc_window[:] = [time.time(), R.FCRDNS_MAX]
        self.assertFalse(R._fcrdns("45.83.64.1", "a.shodan.io")); self.assertEqual(q, [])   # capped, not cached
        R._fc_window[:] = [0.0, 0]
        self.assertTrue(R._fcrdns("45.83.64.1", "a.shodan.io"))

    def test_cached_asn_org_offline(self):
        db.kv_set("intel_asn", "45.83.64.1", {"asn": "AS10439", "org": "CARINET", "prefix": None, "cc": "US"})
        r = R.lookup_ip("45.83.64.1", rdns=False)
        self.assertEqual((r["asn"], r["org"]), ("AS10439", "CARINET")); self.assertEqual(self.net, [])
        self.assertEqual(r["sources"]["contacted"], [])
        self.assertIsNone(R.lookup_ip("45.83.64.2", rdns=False)["org"])

    def test_third_party_gates(self):
        calls = []
        oa, oh = R._asn, R._http_json
        R._asn = lambda a, info=None: calls.append(("asn", str(a))) or {"asn": "AS1", "org": "x"}
        R._http_json = lambda *a, **k: calls.append(("http", a[0])) or {"data": {}}
        try:
            self.cfg["online_lookups"] = True
            R.lookup_ip("8.8.4.4", rdns=False); self.assertEqual(calls, [])                   # online=False
            R.lookup_ip("8.8.4.4", online=True, rdns=False); self.assertEqual(calls, [("asn", "8.8.4.4")])  # no keys
            self.cfg["online_lookups"] = False; calls.clear()
            R.lookup_ip("8.8.4.4", online=True, rdns=False); R.lookup_domain("example.com", online=True)
            self.assertEqual(calls, [])
        finally:
            R._asn, R._http_json = oa, oh
        self.assertEqual(self.net, [])

    # ---------------------------------------------------------------- A1-13: cross-site GET refused
    def test_cross_site_get_refused(self):
        socket.gethostbyaddr = lambda ip: (_ for _ in ()).throw(AssertionError("PTR must not run"))
        c = self._client()
        for hdr in ({"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
                    {"Origin": "http://evil.example"}, {"Referer": "http://evil.example/page"}, {"Origin": "null"}):
            r = c.get("/api/intel/ip/45.33.32.156?online=1", headers=hdr)
            self.assertEqual(r.status_code, 403, hdr)
        self.assertIsNone(db.kv_get("intel_rdns", "45.33.32.156"))
        ok = c.get("/api/intel/ip/45.33.32.156?rdns=0", headers={"Sec-Fetch-Site": "same-origin"})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(c.get("/api/intel/domain/btc-solham.live", headers={"Sec-Fetch-Site": "none"}).status_code, 200)

    def test_http_validation(self):
        c = self._client()
        self.assertEqual(c.get("/api/intel/ip/notanip").status_code, 400)
        self.assertEqual(c.get("/api/intel/domain/bad..dom").status_code, 400)
        j = c.get("/api/intel/domain/x.btc-solham.live").get_json()
        self.assertEqual(j["blocklists"], ["certpl_phish"]); self.assertIn("phishing", j["tags"])
        b = c.post("/api/intel/bulk", json={"ips": ["45.33.32.156", "10.0.0.1"], "domains": ["example.com"]}).get_json()
        self.assertIn("feodo", b["ips"]["45.33.32.156"]["blocklists"]); self.assertEqual(b["ips"]["10.0.0.1"]["blocklists"], [])
        self.assertEqual(self.net, [])

    # ---------------------------------------------------------------- A2-15: loop survives bad config
    def test_loop_survives_config_error(self):
        def boom(k, d=None): raise ValueError("bad config.json")
        config.get = boom
        self.assertFalse(R.downloads_allowed())
        sleeps = []
        oi, os_ = R._initial_load, R.time.sleep
        R._initial_load = lambda: None
        R.time.sleep = lambda s: sleeps.append(s) or (_ for _ in ()).throw(StopIteration)
        try:
            with self.assertRaises(StopIteration): R._loop()          # reached sleep => no crash before it
        finally:
            R._initial_load, R.time.sleep = oi, os_
        self.assertEqual(sleeps, [3600])

    # ---------------------------------------------------------------- A3-10: offline mode + feed age every heartbeat
    def test_health_states_offline_and_age_every_heartbeat(self):
        from core import registry
        now = time.time()
        for f in os.listdir(R.DIR): os.utime(os.path.join(R.DIR, f), (now - 3 * 86400, now - 3 * 86400))
        os.utime(R._path("feodo"), (now - 10 * 86400, now - 10 * 86400))
        R._feed_state.clear(); R._initial_load()
        sleeps = []
        oi, os_ = R._initial_load, R.time.sleep
        R._initial_load = lambda: None

        def stop_after(n):
            def f(s):
                sleeps.append(s)
                if len(sleeps) >= n: raise StopIteration
            return f
        try:
            R.time.sleep = stop_after(3)                               # three heartbeats
            with self.assertRaises(StopIteration): R._loop()
        finally:
            R._initial_load, R.time.sleep = oi, os_
        for d in (registry.health.all()["intel.reputation"]["detail"], R.status()["detail"]):
            self.assertIn("(offline: feed updates disabled)", d)
            self.assertIn("feed age: newest 3d, oldest 10d (some feeds stale)", d)
        st = R.status()
        self.assertFalse(st["feed_updates"]); self.assertFalse(st["stale"])
        self.assertAlmostEqual(st["feed_age_oldest"], 10 * 86400, delta=60)
        self.cfg["feed_updates"] = True                                 # refresh path uses the same detail
        orig = R._download
        R._download = lambda *a, **k: (_ for _ in ()).throw(IOError("mocked: no network"))
        try:
            self.assertTrue(R.refresh())
            for _ in range(200):
                if not R._refreshing.is_set(): break
                time.sleep(0.01)
        finally:
            R._download = orig
        d = registry.health.all()["intel.reputation"]["detail"]
        self.assertIn("(feed updates on)", d); self.assertIn("feed age:", d)
        self.cfg["feed_updates"] = False
        for f in os.listdir(R.DIR): os.utime(os.path.join(R.DIR, f), (now - 20 * 86400, now - 20 * 86400))
        R._feed_state.clear(); R._initial_load()
        self.assertIn("STALE", R.status()["detail"]); self.assertTrue(R.status()["stale"])
        self.assertEqual(self.net, [])

    # ---------------------------------------------------------------- A1-23: URLhaus primary only with abuse.ch key
    def _fake_refresh(self):
        calls = []
        orig = R._download

        def fake(url, dest, timeout=60, max_bytes=0, headers=None):
            calls.append((url, dict(headers or {})))
            if "urlhaus" not in url: raise IOError("skip other feeds")
            if headers and headers.get("Auth-Key") == "BADKEY": raise IOError("HTTP 401")
            with open(dest, "w") as f: f.write("127.0.0.1\tevil-malware.example.net\n127.0.0.1\tnew-evil.example.org\n")
            return 64
        R._download = fake
        try: R._refresh_feeds(force=True)
        finally: R._download = orig
        return [c for c in calls if "urlhaus" in c[0]]

    def test_urlhaus_mirror_without_key(self):
        self.cfg["feed_updates"] = True
        calls = self._fake_refresh()
        self.assertEqual(len(calls), 1)
        self.assertIn("malware-filter", calls[0][0]); self.assertEqual(calls[0][1], {})
        f = {x["name"]: x for x in R.feeds_info()["feeds"]}["urlhaus"]
        self.assertEqual(f["provenance"], "mirror"); self.assertEqual(f["next_source"]["provenance"], "mirror")
        self.assertEqual(R.is_bad_domain("new-evil.example.org"), ["urlhaus"])
        self.assertEqual(self.net, [])

    def test_urlhaus_primary_with_abusech_key(self):
        self.cfg["feed_updates"] = True
        self.cfg["api_keys"] = {"abuseipdb": "", "virustotal": "", "abusech": "SECRETKEY"}
        calls = self._fake_refresh()
        self.assertEqual(len(calls), 1)                                 # primary only, mirror never contacted
        url, hdr = calls[0]
        self.assertTrue(url.startswith("https://urlhaus.abuse.ch/")); self.assertNotIn("SECRETKEY", url)
        self.assertEqual(hdr, {"Auth-Key": "SECRETKEY"})
        j = self._client().get("/api/intel/feeds").get_json()
        f = {x["name"]: x for x in j["feeds"]}["urlhaus"]
        self.assertEqual(f["provenance"], "primary"); self.assertTrue(f["url"].startswith("https://urlhaus.abuse.ch/"))
        self.assertNotIn("SECRETKEY", json.dumps(j))                    # key never exposed by the API
        self.assertEqual(R.is_bad_domain("new-evil.example.org"), ["urlhaus"])
        R._feed_state.clear(); R._initial_load()                        # provenance survives a restart (sidecar)
        self.assertEqual({x["name"]: x for x in R.feeds_info()["feeds"]}["urlhaus"]["provenance"], "primary")
        self.assertEqual(self.net, [])

    def test_urlhaus_primary_failure_keeps_cache_no_mirror_fallback(self):
        self.cfg["feed_updates"] = True
        self.cfg["api_keys"] = {"abusech": "BADKEY"}
        calls = self._fake_refresh()
        self.assertEqual(len(calls), 1); self.assertIn("urlhaus.abuse.ch", calls[0][0])
        st = R._feed_state["urlhaus"]
        self.assertIn("primary source failed", st["error"]); self.assertTrue(st["ok"])
        self.assertEqual(R.is_bad_domain("evil-malware.example.net"), ["urlhaus"])   # cached copy still used
        self.assertEqual({x["name"]: x for x in R.feeds_info()["feeds"]}["urlhaus"]["provenance"], "mirror")

    def test_urlhaus_key_ignored_when_feed_updates_off(self):
        self.cfg["api_keys"] = {"abusech": "SECRETKEY"}
        calls = []
        orig = R.urllib.request.urlopen
        R.urllib.request.urlopen = lambda *a, **k: calls.append(a) or (_ for _ in ()).throw(NetBlocked("urlopen"))
        try: R._refresh_feeds(force=True)
        finally: R.urllib.request.urlopen = orig
        self.assertEqual(calls, []); self.assertEqual(self.net, [])

    # ---------------------------------------------------------------- A3-17: rdns=False never PTRs; contacted accurate
    def test_rdns_false_never_ptr_any_path(self):
        socket.gethostbyaddr = lambda ip: (_ for _ in ()).throw(AssertionError("PTR must not run"))
        self.cfg["online_lookups"] = True
        oa = R._asn
        R._asn = lambda a, info=None: {"asn": None, "org": None}        # no network; contact not flagged
        try:
            for ip in ("45.33.32.156", "192.168.1.10", "127.0.0.1", "2a0b:1234::1", "::1"):
                for online in (False, True):
                    r = R.lookup_ip(ip, online=online, rdns=False)
                    self.assertIsNone(r["rdns"]); self.assertEqual(r["sources"]["contacted"], [], (ip, online))
        finally:
            R._asn = oa
        self.assertIsNone(db.kv_get("intel_rdns", "45.33.32.156"))
        self.assertEqual(self.net, [])

    def test_contacted_private_ptr_and_db_cache(self):
        sent = []
        socket.gethostbyaddr = lambda ip: sent.append(ip) or ("router.lan", [], [ip])
        r = R.lookup_ip("192.168.1.1")
        self.assertEqual(r["rdns"], "router.lan"); self.assertEqual(sent, ["192.168.1.1"])
        self.assertTrue(any("PTR" in x for x in r["sources"]["contacted"]))           # private PTR also disclosed
        R._mem_cache.clear()                                                           # DB cache (e.g. after restart)
        r2 = R.lookup_ip("192.168.1.1"); self.assertEqual(sent, ["192.168.1.1"])
        self.assertEqual(r2["rdns"], "router.lan"); self.assertEqual(r2["sources"]["contacted"], [])
        socket.gethostbyaddr = lambda ip: sent.append(ip) or (_ for _ in ()).throw(socket.herror("no PTR"))
        r3 = R.lookup_ip("45.33.32.157")                                               # failed PTR still = contact
        self.assertIsNone(r3["rdns"]); self.assertTrue(any("PTR" in x for x in r3["sources"]["contacted"]))
        r4 = R.lookup_ip("45.33.32.157"); self.assertEqual(r4["sources"]["contacted"], [])   # negative cache

    def test_contacted_online_only_when_really_sent(self):
        self.cfg["online_lookups"] = True
        self.cfg["api_keys"] = {"abuseipdb": "K1", "virustotal": "K2"}
        http = []
        oh, orr = R._http_json, R._resolver

        class FakeRes:
            def resolve(self, q, t):
                http.append(("dns", q))
                class A: strings = [b"15169 | 8.8.8.0/24 | US | arin | 1992-12-01"]
                return [A()]
        R._resolver = lambda: FakeRes()
        R._http_json = lambda url, *a, **k: http.append(("http", url)) or {"data": {"abuseConfidenceScore": 0}}
        try:
            r = R.lookup_ip("8.8.8.8", online=True, rdns=False)
            self.assertEqual(sorted(r["sources"]["contacted"]), ["AbuseIPDB", "Team Cymru (ASN via DNS)", "VirusTotal"])
            n = len(http)
            R._mem_cache.clear()
            r2 = R.lookup_ip("8.8.8.8", online=True, rdns=False)                       # all served from DB cache
            self.assertEqual(r2["sources"]["contacted"], []); self.assertEqual(len(http), n)
            d = R.lookup_domain("example.com", online=True)
            self.assertEqual(d["sources"]["contacted"], ["VirusTotal"])
            self.assertEqual(R.lookup_domain("example.com", online=True)["sources"]["contacted"], [])
            self.cfg["online_lookups"] = False; n = len(http)                          # offline mode: nothing
            self.assertEqual(R.lookup_ip("9.9.9.9", online=True, rdns=False)["sources"]["contacted"], [])
            self.assertEqual(R.lookup_domain("example.org", online=True)["sources"]["contacted"], [])
            self.assertEqual(len(http), n)
        finally:
            R._http_json, R._resolver = oh, orr
        self.assertEqual(self.net, [])

    def _client(self):
        from flask import Flask
        app = Flask(__name__); app.register_blueprint(R.bp, url_prefix="/api/intel")
        return app.test_client()


if __name__ == "__main__":
    unittest.main(verbosity=2)
