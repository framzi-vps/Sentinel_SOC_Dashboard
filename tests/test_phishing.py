"""Tests for phishing.analyzer / phishing.mailbox. Run: .venv/bin/python -m unittest tests.test_phishing -v"""
import mailbox as _mb
import os, sys, tempfile, time, unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import config, db  # noqa: E402

_TMP = tempfile.mkdtemp(prefix="soc-test-")


def _use_temp_db():
    """Point core.db at a private temp DB (also drops any cached per-thread connection to another DB)."""
    c = getattr(db._local, "c", None)
    if c is not None:
        try:
            c.close()
        except Exception:
            pass
        db._local.c = None
    db.DB_PATH = os.path.join(_TMP, "test.db")
    db.init()


def setUpModule():
    _use_temp_db()


def tearDownModule():
    # close our connection but leave DB_PATH on the temp DB: never point a later test module at data/soc.db
    c = getattr(db._local, "c", None)
    if c is not None:
        c.close()
        db._local.c = None


_use_temp_db()  # also at import, so module-level helpers never touch data/soc.db

from phishing import analyzer as A  # noqa: E402

EML = b"""Return-Path: <bounce@mailer-xyz.top>
Received: from mx.evil-host.top (mx.evil-host.top [185.220.101.4]) by mx.example.net with ESMTP id 1; Mon, 1 Dec 2026 10:00:00 +0000
Authentication-Results: mx.example.net; spf=fail smtp.mailfrom=mailer-xyz.top; dkim=none; dmarc=fail header.from=secure-paypa1.com
From: "PayPal Security" <service@secure-paypa1.com>
Reply-To: helpdesk.paypal@gmail.com
To: victim@example.net
Subject: URGENT: Your account has been suspended - action required
Message-ID: <abc123@secure-paypa1.com>
Date: Mon, 1 Dec 2026 10:00:00 +0000
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="B"

--B
Content-Type: text/html; charset=utf-8

<html><body><p>Dear customer, unusual activity was detected. Verify within 24 hours or your account stays locked.</p>
<a href="http://paypal.com.account-verify.xyz/login?email=victim@example.net">https://www.paypal.com/signin</a>
</body></html>
--B
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="invoice.pdf.exe"

TVqQAAMAAAAEAAAA
--B--
"""

LEGIT_EML = b"""From: GitHub <noreply@github.com>
To: me@example.net
Subject: Your weekly digest
Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/plain

See https://github.com/notifications for details.
"""


class TestDomains(unittest.TestCase):
    def v(self, d):
        return A.analyze_domain(d)

    def test_lookalikes(self):
        # pure lookalike with no other signal is capped at suspicious (brands own defensive typo domains)
        self.assertEqual(self.v("paypa1.com")["verdict"], "suspicious")
        self.assertEqual(self.v("paypa1.com")["brand_match"], "paypal")
        self.assertEqual(self.v("micros0ft-login.com")["verdict"], "malicious")
        self.assertEqual(self.v("paypa1.top")["verdict"], "malicious")
        r = self.v("paypal.com.verify-account.xyz")
        self.assertEqual(r["verdict"], "malicious")
        self.assertEqual(r["registrable"], "verify-account.xyz")
        r = self.v("xn--pypal-4ve.com")
        self.assertEqual(r["verdict"], "malicious")
        self.assertTrue(any("Punycode" in f["title"] for f in r["findings"]))
        self.assertIn(self.v("rnicrosoft-login.com")["verdict"], ("malicious",))
        self.assertIn(self.v("secure-rbc-login.top")["verdict"], ("suspicious", "malicious"))

    def test_safe(self):
        for d in ("google.com", "github.com", "paypal.com", "www.paypal.com", "mail.google.com", "canada.ca",
                  "www.bbc.co.uk", "ubuntu.com", "groups.io"):
            self.assertEqual(self.v(d)["verdict"], "likely_safe", d)

    def test_registrable(self):
        self.assertEqual(A.registrable("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(A.registrable("evil.github.io"), "evil.github.io")
        self.assertEqual(A.registrable("www.cra-arc.gc.ca"), "cra-arc.gc.ca")
        self.assertEqual(A.registrable("1.2.3.4"), "1.2.3.4")

    def test_fast_offline(self):
        doms = [f"host{i}-login-secure.example{i}.xyz" for i in range(200)]
        t = time.perf_counter()
        for d in doms:
            A.analyze_domain(d, offline=True)
        per = (time.perf_counter() - t) / len(doms) * 1000
        self.assertLess(per, 5, f"{per:.2f} ms per domain")


class TestUrls(unittest.TestCase):
    def test_urls(self):
        self.assertEqual(A.analyze_url("javascript:alert(1)")["verdict"], "malicious")
        self.assertEqual(A.analyze_url("http://paypal.com@1.2.3.4/x")["verdict"], "malicious")
        self.assertNotEqual(A.analyze_url("https://example.com/invoice.pdf.exe")["verdict"], "likely_safe")
        self.assertEqual(A.analyze_url("https://github.com/anthropics")["verdict"], "likely_safe")
        r = A.analyze_url("hxxps://login-microsoft[.]com/owa")
        self.assertEqual(r["host"], "login-microsoft.com")
        self.assertNotEqual(r["verdict"], "likely_safe")
        self.assertTrue(any("shortener" in f["title"].lower() for f in A.analyze_url("https://bit.ly/x")["findings"]))

    def test_detect(self):
        self.assertEqual(A.detect_type("8.8.8.8")[0], "ip")
        self.assertEqual(A.detect_type("example.com")[0], "domain")
        self.assertEqual(A.detect_type("example.com/x")[0], "url")
        self.assertEqual(A.detect_type("a@b.com")[0], "email_address")


class TestEml(unittest.TestCase):
    def test_phish(self):
        r = A.analyze_eml(EML)
        titles = " | ".join(f["title"] for f in r["findings"])
        self.assertEqual(r["verdict"], "malicious", titles)
        self.assertIn("Display-name brand impersonation", titles)
        self.assertIn("Link text does not match destination", titles)
        self.assertIn("Reply-To goes to free webmail", titles)
        self.assertIn("DMARC failed", titles)
        self.assertIn("Risky attachment", titles)
        self.assertEqual(r["auth"]["spf"], "fail")
        self.assertEqual(r["received"][0]["ip"], "185.220.101.4")
        self.assertTrue(r["attachments"][0]["risk"] == 4)
        self.assertNotIn("body", r)

    def test_legit(self):
        r = A.analyze_eml(LEGIT_EML)
        self.assertEqual(r["verdict"], "likely_safe", r["findings"])


class TestRecord(unittest.TestCase):
    def test_record_and_alert(self):
        r = A.analyze_domain("secure-paypa1-login.com")
        eid, aid = A.record(r)
        self.assertTrue(eid and aid)
        ev = db.query_events(kind="phish_scan", limit=5, include_noise=True)
        self.assertEqual(ev[0]["data"]["verdict"], "malicious")

    def test_api(self):
        from flask import Flask
        app = Flask(__name__)
        app.register_blueprint(A.bp, url_prefix="/api/phish")
        from phishing import mailbox as M
        app.register_blueprint(M.bp, url_prefix="/api/mailbox")
        c = app.test_client()
        j = c.post("/api/phish/analyze", json={"target": "paypal.com.verify-account.xyz"}).get_json()
        self.assertEqual(j["verdict"], "malicious")
        self.assertTrue(j["alert_id"])
        import io
        j = c.post("/api/phish/analyze", data={"eml": (io.BytesIO(EML), "x.eml")},
                   content_type="multipart/form-data").get_json()
        self.assertEqual(j["type"], "email")
        h = c.get("/api/phish/history?limit=5").get_json()
        self.assertGreaterEqual(len(h), 2)
        self.assertEqual(c.post("/api/phish/analyze", json={}).status_code, 400)
        self.assertEqual(c.get("/api/mailbox/status").status_code, 200)


class TestHardening(unittest.TestCase):
    def test_ssrf_guard(self):
        for u in ("http://127.0.0.1/", "http://localhost/", "http://192.168.50.1/", "http://10.1.2.3/",
                  "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "http://[::ffff:127.0.0.1]/",
                  "http://2130706433/", "http://0x7f000001/", "http://100.64.0.1/", "http://example.com:7777/",
                  "http://8.8.8.8:22/", "file:///etc/passwd", "gopher://127.0.0.1:25/"):
            ch = A._redirect_chain(u)
            self.assertEqual(len(ch), 1, u)
            self.assertIn("error", ch[0], u)
            self.assertNotIn("status", ch[0], u)
        self.assertTrue(A._tls("127.0.0.1").get("blocked"))
        self.assertTrue(A._tls("192.168.1.1").get("blocked"))

    def test_redirect_to_private_blocked(self):
        orig = A._head
        hops = iter([(302, "http://127.0.0.1:7777/api/settings", "x")])
        A._head = lambda url, timeout=5: (A._resolve_public(A.urllib.parse.urlsplit(url).hostname,
                                                             A.urllib.parse.urlsplit(url).port or 80), next(hops))[1]
        orig_res = A._resolve_public
        A._resolve_public = lambda h, p: "93.184.216.34" if h == "public.example" else orig_res(h, p)
        try:
            ch = A._redirect_chain("http://public.example/")
        finally:
            A._head = orig; A._resolve_public = orig_res
        self.assertEqual(ch[0]["status"], 302)
        self.assertTrue(ch[1].get("blocked"), ch)

    def test_offline_no_network(self):
        import socket as S
        def boom(*a, **k): raise AssertionError("network used in offline path")
        saved = (S.socket.connect, S.getaddrinfo, S.create_connection, S.gethostbyaddr)
        S.socket.connect = boom; S.getaddrinfo = boom; S.create_connection = boom; S.gethostbyaddr = boom
        try:
            A._cache.clear()
            A.analyze_domain("secure-paypa1-login.top", offline=True)
            A.analyze_domain("brand-new-domain-123.xyz")
            A.analyze_url("https://login-micros0ft.top/owa?email=a@b.com#x")
            A.analyze_eml(EML)
            A.analyze_ip("8.8.8.8")
            A.analyze_target("paypal.com.verify-account.xyz")
        finally:
            S.socket.connect, S.getaddrinfo, S.create_connection, S.gethostbyaddr = saved

    def test_redos_and_limits(self):
        cases = [lambda: A.analyze_url("http://a.com/?email=" + "a" * 200000),
                 lambda: A.analyze_url("http://" + "a." * 100000 + "com/"),
                 lambda: A.analyze_url("http://a.com/#" + "a" * 200000),
                 lambda: A.analyze_domain("a" * 100000 + ".com"),
                 lambda: A.analyze_eml(b"From: " + b"a" * 200000 + b" <x@y.com>\nSubject: hi\n\nbody"),
                 lambda: A.analyze_eml(b'From: x@y.com\nContent-Type: multipart/mixed; boundary=X\n\n--X\n'
                                       b'Content-Disposition: attachment; filename="' + b" " * 100000 + b'.exe"\n\nAA\n--X--\n'),
                 lambda: A.analyze_eml(b"Content-Type: multipart/mixed; boundary=b0\n\n" + b"".join(
                     b"--b%d\nContent-Type: multipart/mixed; boundary=b%d\n\n" % (i, i + 1) for i in range(3000))),
                 lambda: A.analyze_eml(bytes(range(256)) * 2000),
                 lambda: A.analyze_eml(b"From: a@b.com\nContent-Type: text/plain; charset=x-nope\n"
                                       b"Content-Transfer-Encoding: base64\n\n!!!not-base64"),
                 lambda: A.analyze_eml(b"From: a@b.com\nContent-Type: multipart/mixed; boundary=Z\n\n" +
                                       b"".join(b"--Z\nContent-Type: text/plain\n\nx\n" for _ in range(3000)) + b"--Z--\n")]
        for i, f in enumerate(cases):
            t = time.perf_counter()
            r = f()
            self.assertIn(r["verdict"], ("malicious", "suspicious", "likely_safe", "unknown"))
            self.assertLess(time.perf_counter() - t, 2.0, f"case {i} too slow")

    def test_defensive_registration(self):
        orig = (A._whois, A._dns, A._tls, A._redirect_chain)
        A._whois = lambda reg: {"registrar": "MarkMonitor Inc.", "age_days": 9500, "creation_date": "2000-07-25"}
        A._dns = lambda h, reg: {"a": ["66.211.169.3"], "ns": ["ns1.markmonitor.com"], "mx": [], "spf": None}
        A._tls = lambda h, port=443: {}
        A._redirect_chain = lambda u, max_hops=5: []
        try:
            r = A.analyze_domain("paypa1.com", deep=True)
            self.assertEqual(r["verdict"], "likely_safe", r["findings"])
            self.assertTrue(any(f["title"] == "Probable defensive registration" for f in r["findings"]))
            A._whois = lambda reg: {"registrar": "NameCheap, Inc.", "age_days": 3}
            A._dns = lambda h, reg: {"a": ["1.2.3.4"], "ns": ["dns1.registrar-servers.com"]}
            r = A.analyze_domain("paypa1.com", deep=True)
            self.assertEqual(r["verdict"], "malicious", r["findings"])
        finally:
            A._whois, A._dns, A._tls, A._redirect_chain = orig

    def test_email_entity(self):
        r = A.analyze_eml(EML)
        self.assertEqual(r["entity"], "account-verify.xyz")
        spoof = (b"From: PayPal <service@paypal.com>\nAuthentication-Results: mx; spf=fail; dkim=none; dmarc=fail\n"
                 b"Subject: Account limited\nContent-Type: text/html\n\n"
                 b'<a href="https://paypal-resolution-center.top/login">https://www.paypal.com</a>')
        r = A.analyze_eml(spoof)
        self.assertEqual(r["entity"], "paypal-resolution-center.top")
        eid, aid = A.record(r)
        al = db.get_alert(aid) if aid else None
        if al:
            self.assertEqual(al["entity"], "paypal-resolution-center.top")
        ev = db.query_events(kind="phish_scan", limit=1, include_noise=True)[0]
        self.assertEqual(ev["domain"], "paypal-resolution-center.top")


class TestAuditFixes(unittest.TestCase):
    """Regression tests for audit findings A3-02, A3-08, A1-14, A3-15."""

    def setUp(self):
        _use_temp_db()

    def test_wrapper_entity_is_target_not_redirector(self):  # A3-02
        for u in ("https://www.google.com/url?q=https://paypal.com.verify-account.xyz/login",
                  "https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fpaypal.com.verify-account.xyz%2Flogin&data=x",
                  "https://www.facebook.com/l.php?u=https://paypal.com.verify-account.xyz/login"):
            r = A.analyze_url(u)
            self.assertNotEqual(r["verdict"], "likely_safe", u)
            self.assertEqual(r["entity"], "verify-account.xyz", u)
            self.assertEqual(r["brand_match"], "paypal", u)
            self.assertTrue(r["via"].endswith(("google.com", "outlook.com", "facebook.com")), u)
            _, aid = A.record(r)
            if aid:
                al = db.get_alert(aid)
                self.assertEqual(al["entity"], "verify-account.xyz")
                self.assertNotIn("google", al["entity"])
            ev = db.query_events(kind="phish_scan", limit=1, include_noise=True)[0]
            self.assertEqual(ev["domain"], "verify-account.xyz")

    def test_proofpoint_wrapper_unwrapped_offline(self):  # A3-02: encoded wrappers, unwrapped without fetching
        for u in ("https://urldefense.proofpoint.com/v2/url?u=https-3A__paypal.com.verify-2Daccount.xyz_login&d=x",
                  "https://urldefense.com/v3/__https://paypal.com.verify-account.xyz/login__;!!abc$"):
            r = A.analyze_url(u, offline=True)
            self.assertEqual(r["verdict"], "malicious", u)
            self.assertEqual(r["entity"], "verify-account.xyz", u)
            self.assertEqual(r["brand_match"], "paypal", u)
            self.assertIn("urldefense", r["via"], u)
        r = A.analyze_url("https://urldefense.com/v3/__https://www.microsoft.com/en-us__;!!abc$", offline=True)
        self.assertEqual(r["verdict"], "likely_safe")
        self.assertFalse(r.get("entity"))

    def test_ip_literal_guard_needs_no_resolver(self):  # SSRF guard must not depend on DNS for literals
        import socket as S
        saved = S.getaddrinfo
        S.getaddrinfo = lambda *a, **k: (_ for _ in ()).throw(AssertionError("resolver used for IP literal"))
        try:
            for h in ("127.0.0.1", "10.0.0.1", "::1", "169.254.169.254"):
                with self.assertRaises(A.BlockedTarget):
                    A._resolve_public(h, 443)
            self.assertEqual(A._resolve_public("8.8.8.8", 443), "8.8.8.8")
        finally:
            S.getaddrinfo = saved

    def test_redirect_to_legit_keeps_attacker_host(self):  # A3-02: never pivot onto a legit domain
        r = A.analyze_url("https://evil-login.xyz/go?redirect=https://www.paypal.com/")
        self.assertNotEqual(r.get("entity"), "paypal.com")
        self.assertEqual(A._alert_entity(r), "evil-login.xyz")

    def test_legit_entity_fallback(self):  # A3-02: record never alerts on a legit domain if a bad IOC exists
        res = {"type": "url", "verdict": "malicious", "score": 90, "registrable": "google.com", "target": "x",
               "findings": [], "iocs": {"domains": ["www.google.com", "login.evil.top"]}}
        self.assertEqual(A._alert_entity(res), "evil.top")

    def test_deep_redirect_pivot_mocked(self):  # A3-02 via deep redirect chain (no network: chain is fabricated)
        r = A._R("https://bit.ly/x", "url")
        r.d["registrable"] = "bit.ly"
        chain = [{"url": "https://bit.ly/x", "status": 301, "location": "https://paypal-verify.top/a"},
                 {"url": "https://paypal-verify.top/a", "status": 200, "location": None}]
        A._redirect_findings(r, chain, "bit.ly")
        self.assertEqual(r.d["entity"], "paypal-verify.top")
        self.assertEqual(r.d["via"], "bit.ly")
        self.assertEqual(r.d["brand_match"], "paypal")

    def test_manual_lookup_is_low_unless_host_contacted(self):  # A3-08
        r = A.analyze_domain("paypal.com.verify-account.xyz")
        self.assertEqual(r["verdict"], "malicious")
        _, aid = A.record(r)
        al = db.get_alert(aid)
        self.assertEqual(al["severity"], 1)
        self.assertEqual(al["data"]["origin"], "manual")
        self.assertFalse(al["data"]["host_contacted"])
        db.update_alert(aid, status="closed")
        dns = db.insert_event("dns", "dns_query", domain="login.verify-account.xyz", publish=False)
        _, aid2 = A.record(r)
        al2 = db.get_alert(aid2)
        self.assertEqual(al2["severity"], 3)
        self.assertTrue(al2["data"]["host_contacted"])
        self.assertIn(dns["id"], al2["event_ids"])

    def test_mailbox_severity_high(self):  # A3-08: real mail delivered to this host stays high
        r = A.analyze_eml(EML)
        _, aid = A.record(r, source="mailbox")
        self.assertEqual(db.get_alert(aid)["severity"], 3)

    def test_mitre_and_rule_toggle(self):  # A3-15
        r = A.analyze_eml(EML)
        _, aid = A.record(r, source="mailbox")
        d = db.get_alert(aid)["data"]
        self.assertEqual(d["mitre"], "T1566.001")       # risky .exe attachment
        self.assertEqual(d["rule_name"], "Phishing analysis")
        self.assertIn("evidence", d)
        self.assertEqual(A._mitre_for(A.analyze_domain("paypa1.com"))[0], "T1566.002")
        db.kv_set("detect", "rules_enabled", {"phishing_analysis": False})
        orig = A._rule_enabled
        try:
            import detectors.rules as R
            if "phishing_analysis" in R.RULES:
                R.RULES["phishing_analysis"]["enabled"] = False
        except Exception:
            R = None
        try:
            _, aid = A.record(A.analyze_domain("paypal.com.verify-account.xyz"))
            self.assertIsNone(aid)
        finally:
            db.kv_set("detect", "rules_enabled", {})
            if R and "phishing_analysis" in R.RULES:
                R.RULES["phishing_analysis"]["enabled"] = True
            A._rule_enabled = orig

    def test_header_stuffing_bounded(self):  # A1-14
        hdr = b"".join(b"Received: from h%d.example.net (h%d.example.net [203.0.113.%d]) by mx; Mon, 1 Dec 2026\n"
                       % (i, i, i % 250) for i in range(50000))
        raw = hdr + EML
        t = time.perf_counter()
        r = A.analyze_eml(raw)
        dt = time.perf_counter() - t
        self.assertLess(dt, 1.5, f"{dt:.2f}s")
        titles = [f["title"] for f in r["findings"]]
        self.assertIn("Oversized header block (truncated for analysis)", titles)
        self.assertEqual(r["headers"]["from_addr"], "service@secure-paypa1.com")  # later headers survive
        self.assertLessEqual(len(r["received"]), 50)
        many = b"".join(b"X-H%d: v\n" % i for i in range(20000)) + EML
        t = time.perf_counter()
        r = A.analyze_eml(many)
        self.assertLess(time.perf_counter() - t, 1.5)
        self.assertEqual(r["headers"]["from_addr"], "service@secure-paypa1.com")
        self.assertEqual(r["verdict"], "malicious")
        self.assertEqual(r["auth"]["dmarc"], "fail")


class TestMailbox(unittest.TestCase):
    def test_tail_offsets(self):
        from phishing import mailbox as M
        d = tempfile.mkdtemp(prefix="mb-")
        p = os.path.join(d, "Inbox")
        with open(p, "wb") as f:
            for i in range(50):
                f.write(b"From - Mon Dec  1 10:00:00 2026\nSubject: m%d\n\n" % i + b"x" * (i * 37) + b"\n")
        full, size = M._mbox_offsets(p)
        for chunk in (16, 64, 1000, 1 << 22):
            for n in (1, 5, 49, 50, 300):
                tail, sz = M._mbox_tail_offsets(p, n, chunk=chunk)
                self.assertEqual(tail, full[-n:], (chunk, n)); self.assertEqual(sz, size)

    def test_scan_synthetic_profile(self):
        from phishing import mailbox as M
        prof = tempfile.mkdtemp(prefix="tb-")
        os.makedirs(os.path.join(prof, "Mail", "Local Folders"))
        with open(os.path.join(prof, "prefs.js"), "w") as f:
            f.write("")
        path = os.path.join(prof, "Mail", "Local Folders", "Inbox")
        mb = _mb.mbox(path)
        mb.add(EML)
        mb.add(LEGIT_EML)
        mb.flush()
        mb.close()
        open(path + ".msf", "w").close()
        before = os.path.getmtime(path), os.path.getsize(path)
        stats = M.scan(profiles=[prof])
        self.assertEqual(stats["scanned"], 2, stats)
        self.assertEqual(stats["malicious"], 1, stats)
        self.assertEqual((os.path.getmtime(path), os.path.getsize(path)), before)  # read-only
        stats = M.scan(profiles=[prof])
        self.assertEqual(stats["scanned"], 0)  # remembered Message-IDs / unchanged folder
        msgs = M.list_messages(limit=10)
        self.assertEqual(len(msgs), 2)
        full = M.get_message(msgs[0]["id"])
        self.assertIn("findings", full)
        self.assertNotIn("body", full)


if __name__ == "__main__":
    unittest.main()
