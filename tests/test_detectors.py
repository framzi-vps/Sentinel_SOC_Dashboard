"""Tests for detectors.botfilter and detectors.rules.
Run: .venv/bin/python -m unittest tests.test_detectors -v   (or .venv/bin/python tests/test_detectors.py)"""
import os, sys, tempfile, time, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from core import db  # noqa: E402

_TMP = tempfile.mkdtemp(prefix="soc-test-")
db.DB_PATH = os.path.join(_TMP, "test.db")
db.init()
from detectors import botfilter, rules  # noqa: E402

rules._analyze = lambda d: ({"verdict": "malicious", "score": 90, "findings": [{"severity": 3, "title": "brand impersonation"}]}
                            if "paypa1" in d else {"verdict": "likely_safe", "score": 5, "findings": []})
rules.start()


def alerts(rule, entity=None):
    c = db.conn()
    q, a = "SELECT * FROM alerts WHERE rule=?", [rule]
    if entity is not None: q += " AND entity=?"; a.append(entity)
    return [db._row(r) for r in c.execute(q + " ORDER BY id", a)]


def ev(kind, source="test", **f):
    if "is_noise" not in f:
        f["is_noise"] = botfilter.classify({"kind": kind, **f})[0]
    return db.insert_event(source, kind, **f)


class BotFilter(unittest.TestCase):
    def test_noise(self):
        c = botfilter.classify
        self.assertTrue(c({"kind": "conn_new", "direction": "out", "src_ip": "127.0.0.1", "dst_ip": "127.0.0.1", "dst_port": 631})[0])
        self.assertTrue(c({"kind": "conn_new", "direction": "out", "src_ip": "192.168.1.5", "dst_ip": "224.0.0.251", "dst_port": 5353})[0])
        self.assertTrue(c({"kind": "conn_new", "direction": "out", "dst_ip": "91.189.91.157", "dst_port": 123})[0])
        self.assertTrue(c({"kind": "dns_query", "domain": "incoming.telemetry.mozilla.org"})[0])
        self.assertTrue(c({"kind": "dns_query", "domain": "a1234.dscb.akamaiedge.net"})[0])
        self.assertTrue(c({"kind": "dns_query", "domain": "stats.g.doubleclick.net"})[0])
        self.assertTrue(c({"kind": "dns_query", "domain": "4.3.2.1.in-addr.arpa", "data": {"qtype": "PTR"}})[0])
        self.assertTrue(c({"kind": "conn_new", "direction": "out", "process": "nordvpnd", "dst_ip": "185.1.1.1", "dst_port": 51820,
                           "user": "root", "data": {"exe": None, "exe_unreadable": True}})[0])
        self.assertTrue(c({"kind": "session_open", "user": "root", "data": {"service": "cron"}})[0])
        # scanner identity needs a forward-confirmed PTR in an exact scanner domain (A1-18)
        n, r = c({"kind": "syn_in", "src_ip": "198.20.69.74", "dst_port": 8080,
                  "data": {"rdns": "census1.shodan.io", "rdns_verified": True}})
        self.assertTrue(n); self.assertIn("scanner", r)
        self.assertGreaterEqual(botfilter.scanner_count("198.20.69.74"), 1)

    def test_signal(self):
        c = botfilter.classify
        self.assertFalse(c({"kind": "ssh_failed", "src_ip": "127.0.0.1", "user": "root"})[0])
        self.assertFalse(c({"kind": "conn_new", "direction": "out", "dst_ip": "45.33.32.156", "dst_port": 4444, "process": "nc"})[0])
        self.assertFalse(c({"kind": "dns_query", "domain": "paypa1-login.com"})[0])
        # blocklisted is never noise, even for a CDN-looking domain
        self.assertFalse(c({"kind": "dns_query", "domain": "evil.cloudfront.net", "data": {"blocklists": ["urlhaus"]}})[0])
        # a "system daemon" running from /tmp is never noise
        self.assertFalse(c({"kind": "conn_new", "direction": "out", "process": "snapd", "dst_ip": "1.2.3.4",
                            "dst_port": 443, "data": {"exe": "/tmp/snapd"}})[0])

    def test_allowlist(self):
        botfilter.add_allow("*.corp-example.com"); botfilter.add_allow("10.9.0.0/16"); botfilter.add_allow("proc:syncthing")
        c = botfilter.classify
        self.assertTrue(c({"kind": "dns_query", "domain": "git.corp-example.com"})[0])
        self.assertTrue(c({"kind": "conn_new", "direction": "out", "dst_ip": "10.9.3.4", "dst_port": 22})[0])
        self.assertTrue(c({"kind": "conn_new", "direction": "out", "process": "syncthing", "dst_ip": "8.8.4.4", "dst_port": 22000})[0])
        self.assertIn("10.9.0.0/16", botfilter.get_allowlist())
        botfilter.remove_allow("10.9.0.0/16")
        self.assertFalse(c({"kind": "conn_new", "direction": "out", "dst_ip": "10.9.3.4", "dst_port": 22})[0])


class Rules(unittest.TestCase):
    def test_ssh_bruteforce_and_success(self):
        t0 = time.time() - 100
        for i in range(6):
            ev("ssh_failed", source="auth", src_ip="203.0.113.7", user="root", ts=t0 + i)
        rules.flush()
        a = alerts("ssh_bruteforce", "203.0.113.7")
        self.assertEqual(len(a), 1); self.assertEqual(a[0]["severity"], 3); self.assertEqual(a[0]["data"]["mitre"], "T1110")
        self.assertGreaterEqual(len(a[0]["event_ids"]), 5)
        ev("ssh_success", source="auth", src_ip="203.0.113.7", user="root", ts=t0 + 20)
        rules.flush()
        crit = [x for x in alerts("ssh_bruteforce", "203.0.113.7") if x["severity"] == 4]
        self.assertEqual(len(crit), 1); self.assertEqual(crit[0]["data"]["mitre"], "T1078")

    def test_ssh_below_threshold(self):
        t0 = time.time()
        for i in range(4): ev("ssh_failed", src_ip="203.0.113.99", user="x", ts=t0 + i)
        # failures spread beyond the window don't count
        ev("ssh_failed", src_ip="203.0.113.99", user="x", ts=t0 + 1000)
        rules.flush(); self.assertEqual(alerts("ssh_bruteforce", "203.0.113.99"), [])

    def test_local_bruteforce(self):
        t0 = time.time()
        for i in range(3): ev("sudo_failed", user="mallory", ts=t0 + i)
        rules.flush(); self.assertEqual(len(alerts("local_auth_bruteforce", "mallory")), 1)

    def test_privilege(self):
        ev("user_added", user="backdoor", severity=3, data={"action": "user_added"})
        ev("user_added", user="eve", severity=3, data={"action": "group_member_added", "group": "sudo"})
        ev("sudo", user="newbie", data={"command": "/bin/true"}); ev("sudo", user="newbie", data={"command": "/bin/ls"}); ev("sudo", user="newbie", data={"command": "/bin/bash"})
        ev("sudo", user="root")
        rules.flush()
        self.assertEqual(len(alerts("privilege_change", "backdoor")), 1)
        self.assertEqual(len(alerts("privilege_change", "newbie")), 1)
        e = alerts("privilege_change", "eve"); self.assertEqual(e[0]["data"]["mitre"], "T1098"); self.assertIn("sudo", e[0]["title"])
        self.assertEqual(alerts("privilege_change", "root"), [])

    def test_port_scan(self):
        t0 = time.time()
        for p in range(20, 35): ev("syn_in", source="dns", src_ip="198.51.100.20", dst_port=p, direction="in", ts=t0 + p * 0.1)
        for p in range(1000, 1012): ev("conn_new", direction="in", src_ip="198.51.100.21", dst_port=p, ts=t0)
        rules.flush()
        a = alerts("port_scan", "198.51.100.20"); self.assertEqual(len(a), 1); self.assertEqual(a[0]["data"]["mitre"], "T1046")
        self.assertEqual(len(alerts("port_scan", "198.51.100.21")), 1)

    def test_blocklisted(self):
        ev("conn_new", direction="out", dst_ip="198.51.100.66", dst_port=443, process="curl", data={"blocklists": ["feodo"]})
        ev("dns_query", domain="bad.example.org", data={"blocklists": ["urlhaus"]})
        rules.flush()
        a = alerts("blocklisted_ip", "198.51.100.66"); self.assertEqual(len(a), 1); self.assertEqual(a[0]["severity"], 4)
        self.assertEqual(len(alerts("blocklisted_domain", "bad.example.org")), 1)

    def test_listener_and_ports(self):
        with rules._lock: rules._listen_baseline.add("tcp/22")
        ev("conn_listen", src_ip="0.0.0.0", src_port=22, process="sshd", is_noise=0)
        ev("conn_listen", src_ip="0.0.0.0", src_port=48123, process="nc", is_noise=0)
        ev("conn_listen", src_ip="127.0.0.1", src_port=48124, process="nc")
        # collector style: dst_ip/dst_port, first snapshot marked baseline
        ev("conn_listen", direction="in", dst_ip="::", dst_port=631, proto="tcp", process="cupsd", data={"baseline": True})
        ev("conn_listen", direction="in", dst_ip="0.0.0.0", dst_port=5000, proto="tcp", process="python3", data={"baseline": False})
        ev("conn_new", direction="out", dst_ip="203.0.113.44", dst_port=4444, process="bash")
        rules.flush()
        self.assertEqual(alerts("new_listener", "tcp/22"), [])
        self.assertEqual(len(alerts("new_listener", "tcp/48123")), 1)
        self.assertEqual(alerts("new_listener", "tcp/48124"), [])
        self.assertEqual(alerts("new_listener", "tcp/631"), [])
        self.assertIn("tcp/631", rules._listen_baseline)
        self.assertEqual(len(alerts("new_listener", "tcp/5000")), 1)
        self.assertEqual(len(alerts("suspicious_port_outbound", "203.0.113.44")), 1)

    def test_beaconing(self):
        t0 = time.time() - 1000
        for i in range(8): ev("conn_new", direction="out", dst_ip="203.0.113.80", dst_port=443, process="implant", ts=t0 + i * 60 + (i % 2))
        # irregular series should not alert
        for i, off in enumerate([0, 7, 90, 95, 300, 302, 700, 1500]):
            ev("conn_new", direction="out", dst_ip="203.0.113.81", dst_port=443, process="firefox", ts=t0 + off)
        rules.flush()
        a = alerts("beaconing", "203.0.113.80"); self.assertEqual(len(a), 1)
        self.assertAlmostEqual(a[0]["data"]["evidence"]["interval_s"], 60, delta=2)
        self.assertEqual(alerts("beaconing", "203.0.113.81"), [])

    def test_dga_and_nxdomain(self):
        ev("dns_query", domain="xkq7vz3mpl9w2rtb8hd.com")
        ev("dns_query", domain="www.wikipedia.org")
        t0 = time.time()
        for i in range(22): ev("dns_query", src_ip="192.168.1.50", domain=f"q{i}zzz.net", data={"rcode": "NXDOMAIN"}, ts=t0 + i)
        rules.flush()
        self.assertEqual(len(alerts("dga_like_domain", "xkq7vz3mpl9w2rtb8hd.com")), 1)
        self.assertEqual(alerts("dga_like_domain", "www.wikipedia.org"), [])
        self.assertEqual(len(alerts("dga_like_domain", "192.168.1.50")), 1)
        self.assertFalse(rules.dga_score("accounts.google.com")[0])
        self.assertFalse(rules.dga_score("stackoverflow.com")[0])

    def test_phishing(self):
        ev("dns_query", domain="secure-paypa1-verify.com")
        ev("phish_scan", source="other", domain="login-micros0ft.top", data={"verdict": "suspicious", "score": 60})
        # analyzer-recorded scans (phish / mailbox) already raised "phishing_analysis": no duplicate
        ev("phish_scan", source="phish", domain="dup-micros0ft.top", data={"verdict": "malicious", "score": 90})
        ev("phish_scan", source="mailbox", domain="paypal.com", data={"verdict": "malicious", "type": "email"})
        rules.flush()
        self.assertEqual(len(alerts("phishing_domain", "secure-paypa1-verify.com")), 1)
        self.assertEqual(len(alerts("phishing_domain", "login-micros0ft.top")), 1)
        self.assertEqual(alerts("phishing_domain", "dup-micros0ft.top"), [])
        self.assertEqual(alerts("phishing_domain", "paypal.com"), [])
        self.assertEqual(alerts("phishing_domain", "www.wikipedia.org"), [])

    def test_unusual_process(self):
        ev("conn_new", direction="out", dst_ip="203.0.113.90", dst_port=443, process="kworker",
           data={"exe": "/dev/shm/.x/kworker"})
        ev("conn_new", direction="out", dst_ip="203.0.113.91", dst_port=443, process="python3",
           data={"exe": "/usr/bin/python3 (deleted)"})
        rules.flush()
        self.assertEqual(len(alerts("unusual_process_network", "/dev/shm/.x/kworker")), 1)
        self.assertEqual(len(alerts("unusual_process_network", "/usr/bin/python3 (deleted)")), 1)

    def test_disable_rule_and_api(self):
        from flask import Flask
        app = Flask(__name__); app.register_blueprint(rules.bp, url_prefix="/api/detect")
        cl = app.test_client()
        r = cl.post("/api/detect/rules/suspicious_port_outbound", json={"enabled": False}); self.assertFalse(r.json["enabled"])
        ev("conn_new", direction="out", dst_ip="203.0.113.45", dst_port=31337, process="bash"); rules.flush()
        self.assertEqual(alerts("suspicious_port_outbound", "203.0.113.45"), [])
        self.assertEqual(db.kv_get("detect", "rules_enabled")["suspicious_port_outbound"], False)
        cl.post("/api/detect/rules/suspicious_port_outbound", json={"enabled": True})
        rows = cl.get("/api/detect/rules").json; self.assertEqual(len(rows), len(rules.RULES))
        self.assertTrue(all("mitre" in x and "alerts" in x for x in rows))
        st = cl.get("/api/detect/stats?since=0").json
        self.assertIn("by_rule", st); self.assertIsInstance(st["timeline"], list)
        self.assertIn("x.test", cl.post("/api/detect/allowlist", json={"pattern": "x.test"}).json["patterns"])
        self.assertNotIn("x.test", cl.delete("/api/detect/allowlist?pattern=x.test").json["patterns"])
        self.assertIn("tcp/9999", cl.post("/api/detect/baseline/listeners", json={"port": 9999}).json["ports"])
        self.assertIn("total", cl.get("/api/detect/noise").json)
        self.assertEqual(cl.post("/api/detect/rules/nope", json={}).status_code, 404)


class Tuning(unittest.TestCase):
    """False-positive tuning for a real laptop (Chrome, Claude CLI, NordVPN) + bypass resistance."""

    def test_laptop_traffic_quiet(self):
        rules.flush()          # only judge alerts raised by this test (other tests use attacker names like 'nordvpnd')
        start = db.conn().execute("SELECT COALESCE(MAX(id), 0) FROM alerts").fetchone()[0]
        t0 = time.time() - 5000
        # Chrome GCM push to Google 5228, Claude CLI to Anthropic, dashboard / swarm on loopback, startup snapshots
        evs = [dict(direction="out", dst_ip="74.125.197.188", dst_port=5228, process="chrome"),
               dict(direction="out", dst_ip="160.79.104.10", dst_port=443, process="claude"),
               dict(direction="out", dst_ip="160.79.104.11", dst_port=443, process="claude")]
        for i in range(12):
            for e in evs:
                ev("conn_new", ts=t0 + i * 3, data={"baseline": True}, **e)   # collector restarts every 3 s
        for i in range(10):
            ev("conn_new", direction="local", src_ip="127.0.0.1", dst_ip="127.0.0.1", dst_port=7777, process="chrome", ts=t0 + i * 30)
            ev("conn_new", direction="local", src_ip="127.0.0.1", dst_ip="127.0.0.1", dst_port=8765, process="python3", ts=t0 + i * 30)
        ev("conn_listen", direction="in", dst_ip="127.0.0.1", dst_port=7777, proto="tcp", process="python")
        ev("conn_listen", direction="in", dst_ip="127.0.0.1", dst_port=8765, proto="tcp", process="python3")
        ev("conn_listen", direction="in", dst_ip="127.0.0.1", dst_port=43783, proto="tcp", process="claude")
        ev("conn_listen", direction="in", dst_ip="127.0.0.1", dst_port=9333, proto="tcp", process="chrome")
        ev("conn_new", direction="out", dst_ip="185.1.1.1", dst_port=51820, process="nordvpnd", proto="udp")
        for d in ("claude.ai", "api.anthropic.com", "statsig.anthropic.com", "github.com", "objects.githubusercontent.com",
                  "mtalk.google.com", "chrome.cloudflare-dns.com", "api.nordvpn.com", "nl912.nordvpn.com",
                  "downloads.nordcdn.com", "support.claude.com", "accounts.google.com", "update.googleapis.com"):
            ev("dns_query", domain=d)
        rules.flush()
        c = db.conn()
        bad = [dict(r) for r in c.execute("SELECT rule, entity FROM alerts WHERE id > ? AND (entity IN "
                                          "('74.125.197.188','160.79.104.10','160.79.104.11','127.0.0.1','tcp/7777',"
                                          "'tcp/8765','tcp/43783','tcp/9333','185.1.1.1') OR entity LIKE '%anthropic%' OR "
                                          "entity LIKE '%claude%' OR entity LIKE '%google%' OR entity LIKE '%github%' OR "
                                          "entity LIKE '%nord%' OR entity LIKE '%cloudflare%')", (start,))]
        self.assertEqual(bad, [])

    def test_known_service_beacon_low(self):
        t0 = time.time() - 3000
        for i in range(9): ev("conn_new", direction="out", dst_ip="142.250.1.1", dst_port=443, process="chrome", ts=t0 + i * 60)
        rules.flush()
        a = alerts("beaconing", "142.250.1.1"); self.assertEqual(len(a), 1); self.assertEqual(a[0]["severity"], 1)

    def test_fast_poll_not_beacon(self):
        t0 = time.time() - 3000   # new flow every other 3 s poll -> 6 s "interval": quantisation, not a beacon
        for i in range(12): ev("conn_new", direction="out", dst_ip="203.0.113.150", dst_port=443, process="chrome", ts=t0 + i * 6)
        rules.flush(); self.assertEqual(alerts("beaconing", "203.0.113.150"), [])

    def test_spoofed_scanner_ptr_still_alerts(self):
        t0 = time.time()
        for p in range(100, 115):
            ev("syn_in", source="dns", src_ip="198.51.100.77", dst_port=p, direction="in", ts=t0 + p * 0.01,
               data={"rdns": "scanner.shodan.io"})
            ev("syn_in", source="dns", src_ip="198.51.100.78", dst_port=p, direction="in", ts=t0 + p * 0.01,
               data={"rdns": "scanner.evil.example", "rdns_verified": True})
            ev("syn_in", source="dns", src_ip="198.20.69.75", dst_port=p, direction="in", ts=t0 + p * 0.01,
               data={"rdns": "census2.shodan.io", "rdns_verified": True})
        rules.flush()
        # A1-18: unverified / non-exact scanner PTR claims keep normal severity; only verified shodan is downgraded
        a = alerts("port_scan", "198.51.100.77"); self.assertEqual(len(a), 1); self.assertEqual(a[0]["severity"], 2)
        a = alerts("port_scan", "198.51.100.78"); self.assertEqual(len(a), 1); self.assertEqual(a[0]["severity"], 2)
        a = alerts("port_scan", "198.20.69.75"); self.assertEqual(len(a), 1); self.assertEqual(a[0]["severity"], 1)

    def test_blocklist_tiers(self):
        ev("conn_new", direction="out", dst_ip="198.51.100.70", dst_port=443, process="curl", data={"blocklists": ["cins_badguys"]})
        ev("conn_new", direction="in", src_ip="198.51.100.71", dst_port=22, process="sshd", data={"blocklists": ["ipsum_l3"]})
        ev("conn_new", direction="out", dst_ip="198.51.100.72", dst_port=443, process="nordvpnd", data={"blocklists": ["ipsum_l3"]})
        ev("conn_new", direction="out", dst_ip="198.51.100.73", dst_port=443, process="nordvpnd", data={"blocklists": ["feodo"]})
        rules.flush()
        self.assertEqual(alerts("blocklisted_ip", "198.51.100.70")[0]["severity"], 3)
        self.assertEqual(alerts("blocklisted_ip", "198.51.100.71")[0]["severity"], 2)
        self.assertEqual(alerts("blocklisted_ip", "198.51.100.72")[0]["severity"], 1)
        self.assertEqual(alerts("blocklisted_ip", "198.51.100.73")[0]["severity"], 4)

    def test_botfilter_no_substring_bypass(self):
        c = botfilter.classify
        self.assertFalse(c({"kind": "dns_query", "domain": "akamai-login-verify.xyz"})[0])
        self.assertFalse(c({"kind": "dns_query", "domain": "fastly-update.top"})[0])
        self.assertTrue(c({"kind": "dns_query", "domain": "e123.a.akamaiedge.net"})[0])

    def test_dga_legit(self):
        for d in ("rr3---sn-tt1eln7s.googlevideo.com", "objects.githubusercontent.com", "statsig.anthropic.com",
                  "ec2-23-23-42-90.compute-1.amazonaws.com", "d1a2b3c4d5e6f7.cloudfront.net"):
            self.assertFalse(rules.dga_score(d)[0] and rules.dga_score(d)[1]["score"] >= 5, d)

    def test_cpu_per_event(self):
        t = time.perf_counter()
        for i in range(2000):
            rules.process({"id": None, "kind": "conn_new", "direction": "out", "dst_ip": f"203.0.{i % 200}.{i % 250}",
                           "dst_port": 443, "process": "chrome", "ts": time.time()})
        per = (time.perf_counter() - t) / 2000 * 1e6
        self.assertLess(per, 500, f"{per:.0f} us/event")


class AuditFixes(unittest.TestCase):
    """Regression tests reproducing the audit board's scenarios (fix round)."""
    TRUSTED = next((p for p in ("/usr/bin/env", "/usr/bin/true", "/bin/true") if botfilter.trusted_exe(p)), None)

    def test_A3_04_A1_03_daemon_name_from_user_path_not_noise(self):
        c = botfilter.classify
        for exe in ("/home/alice/.cache/nordvpnd", "/home/alice/.local/bin/NetworkManager"):
            n, r = c({"kind": "conn_new", "direction": "out", "process": exe.rsplit("/", 1)[-1], "dst_ip": "203.0.113.9",
                      "dst_port": 4444, "data": {"exe": exe}})
            self.assertFalse(n, exe); self.assertIn("untrusted", r)
        ev("conn_new", direction="out", process="nordvpnd", dst_ip="45.9.148.3", dst_port=4444,
           data={"exe": "/home/alice/.cache/nordvpnd"})
        t0 = time.time() - 2000
        for i in range(9):
            ev("conn_new", direction="out", process="NetworkManager", dst_ip="203.0.113.201", dst_port=443, ts=t0 + i * 60,
               data={"exe": "/home/alice/.local/bin/NetworkManager"})
        rules.flush()
        self.assertEqual(len(alerts("suspicious_port_outbound", "45.9.148.3")), 1)
        self.assertEqual(len(alerts("beaconing", "203.0.113.201")), 1)
        u = alerts("unusual_process_network", "/home/alice/.cache/nordvpnd")
        self.assertEqual(len(u), 1); self.assertEqual(u[0]["data"]["mitre"], "T1036.005")

    @unittest.skipIf(TRUSTED is None, "no root-owned system binary to use as trusted exe")
    def test_A3_04_trusted_daemon_limited_to_known_ports(self):
        c = botfilter.classify
        self.assertTrue(c({"kind": "conn_new", "direction": "out", "process": "nordvpnd", "dst_ip": "185.1.1.2",
                           "dst_port": 51820, "data": {"exe": self.TRUSTED}})[0])
        self.assertFalse(c({"kind": "conn_new", "direction": "out", "process": "nordvpnd", "dst_ip": "185.1.1.2",
                            "dst_port": 4444, "data": {"exe": self.TRUSTED}})[0])

    def test_A1_09_A3_05_multi_tenant_hosts_still_evaluated(self):
        n, r = botfilter.classify({"kind": "dns_query", "domain": "xq7kz9vj2pw8rtb4m.cloudfront.net"})
        self.assertEqual(r, "multi-tenant host")          # hidden from noise counters, but...
        self.assertFalse(botfilter.classify({"kind": "dns_query", "domain": "paypal-login.storage.googleapis.com"})[1]
                         .startswith("google"))
        ev("dns_query", domain="xq7kz9vj2pw8rtb4m.cloudfront.net")
        ev("dns_query", domain="paypa1-login-verify.storage.googleapis.com")
        ev("dns_query", domain="d1a2b3c4d5e6f7.cloudfront.net")      # provider-assigned distribution id: quiet
        ev("dns_query", domain="pub-3f9a1c0b7d2e4f6a8b9c0d1e2f3a4b5c.r2.dev")
        rules.flush()
        self.assertEqual(len(alerts("dga_like_domain", "xq7kz9vj2pw8rtb4m.cloudfront.net")), 1)
        self.assertEqual(len(alerts("phishing_domain", "paypa1-login-verify.storage.googleapis.com")), 1)
        self.assertEqual(alerts("dga_like_domain", "d1a2b3c4d5e6f7.cloudfront.net"), [])
        self.assertEqual(alerts("dga_like_domain", "pub-3f9a1c0b7d2e4f6a8b9c0d1e2f3a4b5c.r2.dev"), [])

    def test_A1_08_A3_06_listener_on_specific_lan_address(self):
        ev("conn_listen", direction="in", dst_ip="192.168.50.50", dst_port=31337, proto="tcp", process="nc",
           data={"public": True})
        ev("conn_listen", direction="in", dst_ip="10.8.0.2", dst_port=31339, proto="tcp", process="nc")
        ev("conn_listen", direction="in", dst_ip="127.0.0.5", dst_port=31338, proto="tcp", process="nc")
        rules.flush()
        a = alerts("new_listener", "tcp/31337"); self.assertEqual(len(a), 1)
        self.assertEqual(a[0]["data"]["evidence"]["scope"], "specific")
        self.assertEqual(len(alerts("new_listener", "tcp/31339")), 1)
        self.assertEqual(alerts("new_listener", "tcp/31338"), [])

    def test_A2_02_pam_dup_lines_not_counted(self):
        from collectors import logins as L
        def ssh(ip, n, user="root", sec=0):
            for i in range(n):
                L.handle_line(f"Dec 20 21:{10 + sec:02d}:{i * 2:02d} h sshd[1]: pam_unix(sshd:auth): authentication failure; "
                              f"logname= uid=0 euid=0 tty=ssh ruser= rhost={ip}  user={user}")
                L.handle_line(f"Dec 20 21:{10 + sec:02d}:{i * 2 + 1:02d} h sshd[1]: Failed password for {user} from {ip} "
                              f"port {4000 + i} ssh2")
        ssh("45.9.9.31", 3)                 # 3 real attempts = 6 log lines -> below threshold
        ssh("45.9.9.32", 5, sec=1)           # 5 real attempts -> alert with an honest count
        for i in range(2):                  # two mistyped sudo commands (pam line + summary line each)
            L.handle_line(f"Dec 20 21:20:{i * 2:02d} h sudo: pam_unix(sudo:auth): authentication failure; logname=dupuser "
                          f"uid=1000 euid=0 tty=/dev/pts/0 ruser=dupuser rhost=  user=dupuser")
            L.handle_line(f"Dec 20 21:20:{i * 2 + 1:02d} h sudo: dupuser : 1 incorrect password attempt ; TTY=pts/0 ; "
                          f"PWD=/home/dupuser ; USER=root ; COMMAND=/usr/bin/id")
        rules.flush()
        self.assertEqual(alerts("ssh_bruteforce", "45.9.9.31"), [])
        a = alerts("ssh_bruteforce", "45.9.9.32"); self.assertEqual(len(a), 1)
        self.assertEqual(a[0]["data"]["evidence"]["attempts"], 5)
        self.assertEqual(alerts("local_auth_bruteforce", "dupuser"), [])

    def test_A1_19_ipv6_prefix_and_user_aggregation(self):
        t0 = time.time()
        for a in range(3):
            for i in range(4):
                ev("ssh_failed", source="auth", src_ip=f"2001:db8:1:2::{a + 1:x}", user="admin6", ts=t0 + a * 10 + i)
        rules.flush()
        self.assertEqual(alerts("ssh_bruteforce", "2001:db8:1:2::1"), [])
        self.assertEqual(len(alerts("ssh_bruteforce", "2001:db8:1:2::/64")), 1)
        for i in range(21):                  # distributed: 21 sources in different /24s, one try each, same user
            ev("ssh_failed", source="auth", src_ip=f"198.{18 + i % 2}.{i}.9", user="svcacct", ts=t0 + i)
        rules.flush()
        self.assertEqual(len(alerts("ssh_bruteforce", "user:svcacct")), 1)

    def test_A1_12_allowlist_blast_radius_guard(self):
        for bad in ("*", "0.0.0.0/0", "::/0", "10.0.0.0/8", "proc:*", "port:443", "*.com", "*.cloudfront.net", "a*b.com"):
            with self.assertRaises(ValueError, msg=bad): botfilter.validate_allow(bad)
        from flask import Flask
        app = Flask(__name__); app.register_blueprint(rules.bp, url_prefix="/api/detect")
        cl = app.test_client()
        self.assertEqual(cl.post("/api/detect/allowlist", json={"pattern": "*"}).status_code, 400)
        self.assertNotIn("*", botfilter.get_allowlist())
        r = cl.post("/api/detect/allowlist", json={"pattern": "host.example.net", "dry_run": True}).json
        self.assertIn("matched_24h", r); self.assertNotIn("host.example.net", botfilter.get_allowlist())
        self.assertFalse(botfilter.classify({"kind": "conn_new", "direction": "out", "dst_ip": "203.0.113.7",
                                             "dst_port": 4444, "process": "nc"})[0])

    def test_A3_16_mitre_mappings(self):
        self.assertNotEqual(rules.RULES["new_listener"]["mitre"], "T1571")
        self.assertNotEqual(rules.RULES["unusual_process_network"]["mitre"], "T1036")
        a = alerts("unusual_process_network", "/usr/bin/python3 (deleted)")
        if a: self.assertEqual(a[0]["data"]["mitre"], "T1070.004")

    def test_A3_15_phishing_analysis_registered(self):
        r = rules.RULES["phishing_analysis"]
        self.assertTrue(r["enabled"]); self.assertEqual(r["mitre"], "T1566")
        from flask import Flask
        app = Flask(__name__); app.register_blueprint(rules.bp, url_prefix="/api/detect")
        cl = app.test_client()
        self.assertFalse(cl.post("/api/detect/rules/phishing_analysis", json={"enabled": False}).json["enabled"])
        self.assertFalse(rules.RULES["phishing_analysis"]["enabled"])
        cl.post("/api/detect/rules/phishing_analysis", json={"enabled": True})

    def test_A2_16_classify_count_false(self):
        before = botfilter.stats()
        e = {"kind": "syn_in", "src_ip": "198.20.69.99", "dst_port": 81,
             "data": {"rdns": "x.shodan.io", "rdns_verified": True}}
        self.assertTrue(botfilter.classify(e, count=False)[0])
        after = botfilter.stats()
        self.assertEqual((before["total"], before["noise"]), (after["total"], after["noise"]))
        self.assertEqual(botfilter.scanner_count("198.20.69.99"), 0)

    @unittest.skipIf(TRUSTED is None, "no root-owned system binary to use as trusted exe")
    def test_R2_upgraded_exe_not_alerted_but_implant_is(self):
        c = botfilter.classify
        up = {"exe": self.TRUSTED + " (deleted)", "exe_deleted": True, "exe_replaced": True}
        # apt upgrade: daemon keeps running the old (deleted) inode, trusted root-owned file is back at the path
        n, r = c({"kind": "conn_new", "direction": "out", "process": "nordvpnd", "dst_ip": "185.1.1.3", "dst_port": 51820,
                  "data": up})
        self.assertTrue(n, r)
        ev("conn_new", direction="out", process="chrome", dst_ip="203.0.113.230", dst_port=443, data=dict(up))
        # attacker deletes own implant after launch: /tmp, home dir, or not replaced by a trusted file -> HIGH
        ev("conn_new", direction="out", process="kworker", dst_ip="203.0.113.231", dst_port=443,
           data={"exe": "/tmp/.x/kworker (deleted)", "exe_deleted": True, "exe_replaced": True})
        ev("conn_new", direction="out", process="updater", dst_ip="203.0.113.232", dst_port=443,
           data={"exe": "/home/alice/.local/bin/updater (deleted)", "exe_deleted": True, "exe_replaced": False})
        ev("conn_new", direction="out", process="sysd", dst_ip="203.0.113.233", dst_port=443,
           data={"exe": "/usr/bin/zz-not-there-sysd (deleted)", "exe_deleted": True})
        ev("conn_new", direction="out", process="sysd", dst_ip="203.0.113.234", dst_port=443,     # replaced flag forged
           data={"exe": "/usr/bin/zz-not-there-sysd2 (deleted)", "exe_deleted": True, "exe_replaced": True})
        rules.flush()
        self.assertEqual(alerts("unusual_process_network", self.TRUSTED + " (deleted)"), [])
        for exe in ("/tmp/.x/kworker (deleted)", "/home/alice/.local/bin/updater (deleted)",
                    "/usr/bin/zz-not-there-sysd (deleted)", "/usr/bin/zz-not-there-sysd2 (deleted)"):
            a = alerts("unusual_process_network", exe); self.assertEqual(len(a), 1, exe)
            self.assertEqual(a[0]["severity"], 3, exe)
        self.assertFalse(c({"kind": "conn_new", "direction": "out", "process": "nordvpnd", "dst_ip": "185.1.1.3",
                            "dst_port": 51820, "data": {"exe": "/tmp/nordvpnd (deleted)", "exe_deleted": True,
                                                        "exe_replaced": True}})[0])

    def test_R2_unreadable_exe_needs_system_account(self):
        import getpass
        c = botfilter.classify
        def cl(user, data, proc="nordvpnd", port=51820):
            return c({"kind": "conn_new", "direction": "out", "process": proc, "dst_ip": "185.1.1.4", "dst_port": port,
                      "user": user, "data": data})[0]
        U = {"exe": None, "exe_unreadable": True}
        self.assertTrue(cl("root", U))                                   # real root daemon we can't inspect
        self.assertFalse(cl("postgres", U))                              # nordvpnd must run as root
        self.assertFalse(cl("nobody", U)); self.assertFalse(cl(None, U))
        self.assertFalse(cl("root", {}))                                 # exe missing but not flagged unreadable
        self.assertFalse(cl("root", {"exe": None, "exe_unreadable": False}))
        self.assertFalse(cl(getpass.getuser(), U))                       # our own processes always have a readable exe
        self.assertTrue(cl("daemon", U, proc="snap-store", port=443))    # uid 1 system account, no dedicated user known
        self.assertFalse(cl("nobody", U, proc="snap-store", port=443))
        self.assertFalse(cl("alice-svc-not-a-user", U, proc="snap-store", port=443))
        self.assertTrue(botfilter._system_account("avahi", "avahi-daemon"))
        self.assertFalse(botfilter._system_account("www-data", "avahi-daemon"))

    def test_A1_21_dns_tunnel(self):
        import random
        rnd = random.Random(7); t0 = time.time()
        for i in range(45):
            sub = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(30))
            ev("dns_query", domain=f"{sub}.tunnel-exfil.net", data={"qtype": "TXT"}, ts=t0 + i)
        rules.flush()
        self.assertEqual(len(alerts("dns_tunnel", "tunnel-exfil.net")), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
