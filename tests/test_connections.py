"""Unit tests for collectors.connections. Run: .venv/bin/python -m unittest tests.test_connections -v
No real sockets, no network: psutil.net_connections / net_io_counters are replaced with fakes.
Every test gets its own temp DB (core.db.DB_PATH set in setUp), so data/soc.db is never touched and the module
can run together with the other test modules in one unittest invocation."""
import os, shutil, socket, sys, tempfile, time, types, unittest
from collections import namedtuple
from unittest import mock
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import psutil
from core import db
from collectors import connections as C

addr = C.Addr
sconn = C.SConn
TCP, UDP = socket.SOCK_STREAM, socket.SOCK_DGRAM
ME = os.getpid()
NIC = namedtuple("NIC", "bytes_sent bytes_recv packets_sent packets_recv errin errout dropin dropout",
                 defaults=(0,) * 6)

def tcp(l, r=(), status=psutil.CONN_ESTABLISHED, pid=ME, fam=socket.AF_INET):
    return sconn(-1, fam, TCP, addr(*l), addr(*r) if r else (), status, pid)

def listen(ip, port, pid=ME):
    return tcp((ip, port), (), psutil.CONN_LISTEN, pid)


class Base(unittest.TestCase):
    def setUp(self):
        old = getattr(db._local, "c", None)
        if old is not None:
            try: old.close()
            except Exception: pass
            db._local.c = None
        self.tmp = tempfile.mkdtemp(prefix="soc-test-conn-")
        self._old_path = db.DB_PATH
        db.DB_PATH = os.path.join(self.tmp, "test.db"); db.init()
        with C._lock:
            C._flows.clear(); C._listeners.clear()
        C._proc_cache.clear(); C._bw_cache.clear()
        C._state.update(io=None, intel_sig=None, last_poll=0.0, polls=0)
        self.conns = []
        self.nics = {"lo": NIC(0, 0)}
        self.patches = [mock.patch.object(C, "_get_conns", lambda: list(self.conns)),
                        mock.patch.object(C, "_intel", lambda: None),
                        mock.patch.object(C, "_botfilter", lambda: None),
                        mock.patch.object(C.psutil, "net_io_counters", lambda pernic=False: dict(self.nics))]
        for p in self.patches: p.start()

    def tearDown(self):
        for p in self.patches: p.stop()
        c = getattr(db._local, "c", None)
        if c is not None: c.close(); db._local.c = None
        db.DB_PATH = self._old_path
        shutil.rmtree(self.tmp, ignore_errors=True)

    def events(self, kind=None):
        return db.query_events(source="connections", kind=kind, include_noise=True, limit=1000)

    def client(self):
        from flask import Flask
        app = Flask(__name__); app.register_blueprint(C.bp, url_prefix="/api/traffic")
        return app.test_client()


class TestClassification(Base):
    def test_baseline_then_new_listener_and_flows(self):
        self.conns = [listen("127.0.0.1", 631), tcp(("192.168.1.10", 50000), ("142.250.1.1", 443))]
        C._poll(first=True)
        base = self.events("conn_listen")
        self.assertEqual(len(base), 1); self.assertEqual(base[0]["severity"], 0); self.assertTrue(base[0]["data"]["baseline"])
        self.assertTrue(self.events("conn_new")[0]["data"]["baseline"])
        # after baseline: wildcard listener (fake — no real socket opened), inbound + loopback flows
        self.conns += [listen("0.0.0.0", 31337), listen("::", 8080),
                       tcp(("192.168.1.10", 31337), ("203.0.113.9", 40000)),
                       tcp(("127.0.0.1", 40001), ("127.0.0.1", 631)), tcp(("127.0.0.1", 631), ("127.0.0.1", 40001))]
        C._poll(first=False)
        ls = {e["dst_port"]: e for e in self.events("conn_listen")}
        self.assertEqual(ls[31337]["severity"], 2); self.assertFalse(ls[31337]["data"]["baseline"])
        self.assertEqual(ls[8080]["severity"], 2)
        new = [e for e in self.events("conn_new") if not e["data"].get("baseline")]
        inbound = [e for e in new if e["direction"] == "in"]
        self.assertEqual(len(inbound), 1)
        self.assertEqual((inbound[0]["src_ip"], inbound[0]["dst_port"]), ("203.0.113.9", 31337))
        local = [e for e in new if e["direction"] == "local"]
        self.assertEqual(len(local), 2); self.assertTrue(all(e["is_noise"] for e in local))
        out = [e for e in self.events("conn_new") if e["direction"] == "out"][0]
        self.assertEqual((out["src_ip"], out["dst_ip"], out["dst_port"]), ("192.168.1.10", "142.250.1.1", 443))
        self.assertIn("→ 142.250.1.1:443", out["summary"])
        # unchanged flows are not re-emitted
        n = len(self.events()); C._poll(first=False); self.assertEqual(len(self.events()), n)

    def test_blocklisted_flow_severity3(self):
        fake = types.SimpleNamespace(status=lambda: {}, country=lambda ip: "ZZ",
                                     is_bad_ip=lambda ip: ["feedX"] if ip == "198.51.100.66" else [])
        with mock.patch.object(C, "_intel", lambda: fake):
            self.conns = [tcp(("10.0.0.2", 51000), ("198.51.100.66", 4444))]
            C._poll(first=True)
        e = self.events("conn_new")[0]
        self.assertEqual(e["severity"], 3); self.assertEqual(e["data"]["blocklists"], ["feedX"])
        self.assertEqual(e["data"]["country"], "ZZ")

    def test_reenrich_when_intel_becomes_ready(self):
        ready = {"v": False}
        fake = types.SimpleNamespace(status=lambda: {"feeds_loaded": 5 if ready["v"] else 0, "country_db": ready["v"]},
                                     country=lambda ip: "ZZ" if ready["v"] else None,
                                     is_bad_ip=lambda ip: ["testfeed"] if ready["v"] and not ip.startswith("127.") else [])
        with mock.patch.object(C, "_intel", lambda: fake):
            self.conns = [tcp(("10.0.0.2", 51000), ("198.51.100.7", 443))]
            C._poll(first=True); C._poll(first=False)
            ready["v"] = True; C._poll(first=False)
        re = [e for e in self.events("conn_new") if e["data"].get("reenriched")]
        self.assertEqual(len(re), 1); self.assertEqual(re[0]["severity"], 3)
        live = self.client().get("/api/traffic/live").get_json()["connections"]
        self.assertEqual(live[0]["country"], "ZZ")


class TestRedaction(unittest.TestCase):
    """A1-17: secrets in argv must not reach the DB."""
    CASES = [
        (["curl", "-H", "Authorization: Bearer ghp_abcdefghijklmnopqrstuvwxyz0123", "https://api.github.com"], ["ghp_", "abcdefghij"]),
        (["mysql", "-uroot", "-pSuperSecret1", "db"], ["SuperSecret1"]),
        (["app", "--password=hunter2"], ["hunter2"]),
        (["app", "--password", "hunter2"], ["hunter2"]),
        (["app", "--api-key", "AKIAABCDEFGHIJKLMNOP"], ["AKIAABCDEFGHIJKLMNOP"]),
        (["git", "clone", "https://bob:s3cr3t@example.org/r.git"], ["s3cr3t"]),
        (["wget", "https://x.test/f?id=1&token=abc123def"], ["abc123def"]),
        (["curl", "-u", "bob:pa55w0rd", "https://x.test"], ["pa55w0rd"]),
        (["env", "TOKEN=xyz987", "run"], ["xyz987"]),
        (["tool", "sk-abcdefghijklmnopqrstuvwxyz12"], ["sk-abcdefghijklmnop"]),
    ]
    def test_secrets_removed(self):
        for argv, secrets in self.CASES:
            out = C.redact_cmdline(argv)
            for s in secrets: self.assertNotIn(s, out, (argv, out))
            self.assertIn("[REDACTED]", out, argv)
            self.assertTrue(out.startswith(argv[0]))

    def test_benign_kept_and_capped(self):
        self.assertEqual(C.redact_cmdline(["/usr/bin/python3", "-m", "http.server", "8000"]), "/usr/bin/python3 -m http.server 8000")
        self.assertEqual(C.redact_cmdline(["firefox", "https://example.org/page?q=cats"]), "firefox https://example.org/page?q=cats")
        self.assertLessEqual(len(C.redact_cmdline(["x"] + ["a" * 100] * 10)), 300)

    def test_proc_info_uses_redaction(self):
        p = mock.MagicMock(); p.create_time.return_value = 1.0; p.name.return_value = "curl"
        p.cmdline.return_value = ["curl", "--token=TOPSECRET", "https://x.test"]
        p.oneshot.return_value.__enter__ = lambda s: s; p.oneshot.return_value.__exit__ = lambda s, *a: False
        C._proc_cache.clear()
        with mock.patch.object(C.psutil, "Process", lambda pid: p):
            info = C._proc_info(424242)
        self.assertNotIn("TOPSECRET", info["cmdline"]); C._proc_cache.clear()


class TestBandwidthCounter(Base):
    """A2-05: loopback and VPN tunnel must not be counted."""
    def test_excludes_loopback_and_vpn(self):
        phys = {"wlo1"}
        with mock.patch.object(C, "_is_physical", lambda n: n in phys):
            self.nics = {"lo": NIC(0, 0), "wlo1": NIC(1000, 2000), "nordlynx": NIC(500, 900)}
            C._poll(first=True)
            self.nics = {"lo": NIC(10**8, 10**8), "wlo1": NIC(1000 + 3000, 2000 + 6000), "nordlynx": NIC(500 + 2900, 900 + 5800)}
            C._state["io"] = (C._state["io"][0] - 3.0, C._state["io"][1])   # pretend 3 s elapsed
            C._poll(first=False)
        sent = db.query_metrics("net.bytes_sent"); recv = db.query_metrics("net.bytes_recv")
        self.assertAlmostEqual(sent[-1]["value"], 1000, delta=5)       # only wlo1: 3000 B / 3 s
        self.assertAlmostEqual(recv[-1]["value"], 2000, delta=5)
        self.assertEqual(sent[-1]["labels"]["ifaces"], ["wlo1"])

    def test_fallback_without_sysfs_and_counter_reset(self):
        with mock.patch.object(C, "_is_physical", lambda n: False):
            self.assertEqual(sorted(C.wan_interfaces({"lo": 0, "eth0": 0, "tun0": 0, "wg0": 0, "docker0": 0})), ["eth0"])
            self.nics = {"eth0": NIC(5000, 5000)}; C._poll(first=True)
            self.nics = {"eth0": NIC(10, 10), "eth1": NIC(9999, 9999)}; C._poll(first=False)   # reset + new NIC
        self.assertEqual(db.query_metrics("net.bytes_sent")[-1]["value"], 0)

    def test_real_host_interfaces_exclude_lo(self):
        self.assertNotIn("lo", C.wan_interfaces({n: 0 for n in os.listdir("/sys/class/net")}))


class TestBandwidthEndpoint(Base):
    """A2-06: /bandwidth must stay fast with a full week of metrics (retention window)."""
    def fill_week(self, now):
        rows, step = [], 3.0
        t = now - 7 * 86400
        while t < now:
            v = (t % 600)
            rows += [(t, "net.bytes_sent", v, "{}"), (t, "net.bytes_recv", v * 2, "{}"), (t, "net.conn_count", 30, "{}")]
            t += step
        c = db.conn(); c.executemany("INSERT INTO metrics VALUES(?,?,?,?)", rows); c.commit()
        return len(rows)

    def test_week_of_data_is_fast_and_correct(self):
        now = time.time(); n = self.fill_week(now)
        self.assertGreater(n, 600000)
        t = self.client()
        timings = {}
        for since in (900, 3600, 86400, 604800):
            t0 = time.perf_counter(); r = t.get(f"/api/traffic/bandwidth?since={since}"); first = time.perf_counter() - t0
            t0 = time.perf_counter(); r2 = t.get(f"/api/traffic/bandwidth?since={since}"); again = time.perf_counter() - t0
            timings[since] = (round(first * 1000), round(again * 1000))
            d = r2.get_json()
            self.assertEqual(r.status_code, 200)
            self.assertLessEqual(len(d["sent"]), 610, since); self.assertGreater(len(d["sent"]), 50, since)
            self.assertTrue(all(abs(p[1] - 30) < 0.01 for p in d["conns"]))
            self.assertLess(again, 0.15, (since, timings))        # repeat poll (cached buckets) is cheap
        print("\n  bandwidth ms (first, repeat):", timings, file=sys.stderr)
        self.assertLess(timings[604800][0], 1500, timings)
        # bucket averages equal a naive average over the same rows
        d = t.get("/api/traffic/bandwidth?since=86400").get_json()
        ts, val = d["recv"][len(d["recv"]) // 2]
        span = 300
        b0 = int(ts // span) * span
        exp = db.conn().execute("SELECT AVG(value) FROM metrics WHERE name='net.bytes_recv' AND ts>=? AND ts<?",
                                (b0, b0 + span)).fetchone()[0]
        self.assertAlmostEqual(val, exp, delta=0.2)

    def test_short_range_raw_and_new_rows_appear(self):
        now = time.time()
        for i in range(10): db.record_metric("net.bytes_sent", i, ts=now - 30 + i * 3)
        d = self.client().get("/api/traffic/bandwidth?since=600").get_json()
        self.assertEqual([p[1] for p in d["sent"]], [float(i) for i in range(10)])


class TestExe(Base):
    """W4 round 2: every connection/listener event carries the real exe (read from /proc, not psutil, which hides
    ' (deleted)'), with exe_deleted / exe_replaced / exe_unreadable markers. /proc is faked in a temp dir."""
    def setUp(self):
        super().setUp()
        self.proc = os.path.join(self.tmp, "proc"); os.makedirs(os.path.join(self.proc, "self"))
        self.bin = os.path.join(self.tmp, "bin"); os.makedirs(self.bin)
        p = mock.patch.object(C, "PROC", self.proc); p.start(); self.patches.append(p)
        self.fake = {}
        def proc_factory(pid):
            if pid not in self.fake: raise psutil.NoSuchProcess(pid)
            name, user = self.fake[pid]
            m = mock.MagicMock(); m.create_time.return_value = 1.0; m.name.return_value = name
            m.username.return_value = user; m.cmdline.return_value = [name]
            m.oneshot.return_value.__enter__ = lambda s: s; m.oneshot.return_value.__exit__ = lambda s, *a: False
            m.exe.side_effect = AssertionError("psutil exe() must not be used on Linux (strips ' (deleted)')")
            return m
        p = mock.patch.object(C.psutil, "Process", proc_factory); p.start(); self.patches.append(p)

    def fake_proc(self, pid, name, target=None, user="alice"):
        """target=None -> no exe link (unreadable)."""
        self.fake[pid] = (name, user)
        os.makedirs(os.path.join(self.proc, str(pid)), exist_ok=True)
        if target is not None: os.symlink(target, os.path.join(self.proc, str(pid), "exe"))

    def test_read_exe_present_deleted_unreadable(self):
        good = os.path.join(self.bin, "tool"); open(good, "w").close()
        self.fake_proc(101, "tool", good)
        self.fake_proc(102, "implant", os.path.join(self.bin, "implant (deleted)"))
        self.fake_proc(103, "sshd", None, user="root")
        r = C.read_exe(101)
        self.assertEqual(r, {"exe": good, "exe_deleted": False, "exe_replaced": False, "exe_unreadable": False})
        r = C.read_exe(102)
        self.assertTrue(r["exe_deleted"]); self.assertTrue(r["exe"].endswith(" (deleted)")); self.assertFalse(r["exe_replaced"])
        self.assertTrue(C.read_exe(103)["exe_unreadable"]); self.assertIsNone(C.read_exe(103)["exe"])
        self.assertTrue(C.read_exe(None)["exe_unreadable"])
        real_readlink = os.readlink
        def denied(path, *a, **k):
            if path.startswith(self.proc): raise PermissionError(13, "denied")
            return real_readlink(path, *a, **k)
        with mock.patch.object(C.os, "readlink", denied):
            self.assertEqual(C.read_exe(101)["exe_unreadable"], True)      # another user's process: EACCES

    def test_deleted_then_replaced_by_root_owned_file(self):
        path = os.path.join(self.bin, "NetworkManager"); open(path, "w").close(); os.chmod(path, 0o755)
        self.fake_proc(104, "NetworkManager", path + " (deleted)")
        self.assertFalse(C.read_exe(104)["exe_replaced"])                  # exists but owned by us, not root
        real_stat = os.stat
        def as_root(p, *a, **k):
            st = real_stat(p, *a, **k)
            if p == path: return types.SimpleNamespace(st_uid=0, st_mode=st.st_mode)
            return st
        with mock.patch.object(C.os, "stat", as_root):
            r = C.read_exe(104)
        self.assertTrue(r["exe_deleted"] and r["exe_replaced"])

    def test_events_carry_exe_markers(self):
        good = os.path.join(self.bin, "curl"); open(good, "w").close()
        self.fake_proc(201, "curl", good)
        self.fake_proc(202, "implant", os.path.join(self.bin, "implant (deleted)"))
        self.fake_proc(203, "avahi-daemon", None, user="avahi")
        self.conns = [listen("127.0.0.1", 9999, pid=203)]
        C._poll(first=True)
        self.conns += [tcp(("10.0.0.2", 51000), ("198.51.100.7", 443), pid=201),
                       tcp(("10.0.0.2", 51001), ("198.51.100.8", 4444), pid=202),
                       tcp(("10.0.0.2", 5353), ("198.51.100.9", 5353), pid=203),
                       tcp(("10.0.0.2", 51002), ("198.51.100.10", 80), pid=None),
                       listen("0.0.0.0", 31337, pid=202)]
        C._poll(first=False)
        by_pid = {e["pid"]: e for e in self.events("conn_new")}
        self.assertEqual(by_pid[201]["data"]["exe"], good)
        self.assertNotIn("exe_unreadable", by_pid[201]["data"]); self.assertNotIn("exe_deleted", by_pid[201]["data"])
        self.assertTrue(by_pid[202]["data"]["exe_deleted"]); self.assertTrue(by_pid[202]["data"]["exe"].endswith("(deleted)"))
        self.assertTrue(by_pid[203]["data"]["exe_unreadable"]); self.assertIsNone(by_pid[203]["data"]["exe"])
        self.assertTrue(by_pid[None]["data"]["exe_unreadable"])
        ls = {e["dst_port"]: e for e in self.events("conn_listen")}
        self.assertTrue(ls[9999]["data"]["exe_unreadable"]); self.assertTrue(ls[31337]["data"]["exe_deleted"])
        api = {l["port"]: l for l in self.client().get("/api/traffic/listeners").get_json()}
        self.assertTrue(api[31337]["exe_deleted"]); self.assertTrue(api[9999]["exe_unreadable"])

    def test_exe_refreshed_for_cached_process(self):
        """The binary can be deleted while the process keeps running: the per-pid cache must not freeze exe."""
        path = os.path.join(self.bin, "svc"); open(path, "w").close()
        self.fake_proc(301, "svc", path)
        self.assertFalse(C._proc_info(301)["exe_deleted"])
        os.remove(os.path.join(self.proc, "301", "exe")); os.symlink(path + " (deleted)", os.path.join(self.proc, "301", "exe"))
        self.assertTrue(C._proc_info(301)["exe_deleted"])

    def test_reenriched_event_keeps_exe(self):
        good = os.path.join(self.bin, "curl"); open(good, "w").close()
        self.fake_proc(401, "curl", good)
        ready = {"v": False}
        fake = types.SimpleNamespace(status=lambda: {"feeds_loaded": 5 if ready["v"] else 0},
                                     country=lambda ip: None, is_bad_ip=lambda ip: ["f"] if ready["v"] else [])
        with mock.patch.object(C, "_intel", lambda: fake):
            self.conns = [tcp(("10.0.0.2", 51000), ("198.51.100.7", 443), pid=401)]
            C._poll(first=True); ready["v"] = True; C._poll(first=False)
        re = [e for e in self.events("conn_new") if e["data"].get("reenriched")]
        self.assertEqual(re[0]["data"]["exe"], good)

    def test_real_own_process_exe_readable(self):
        with mock.patch.object(C, "PROC", "/proc"):
            r = C.read_exe(os.getpid())
        self.assertFalse(r["exe_unreadable"]); self.assertEqual(os.path.realpath(r["exe"]), os.path.realpath(sys.executable))

    def test_botfilter_consumes_markers(self):
        """Integration with W4's real bot filter: a daemon name with a deleted/user-owned exe is never noise."""
        from detectors import botfilter as bf
        self.fake_proc(501, "avahi-daemon", os.path.join(self.bin, "avahi-daemon (deleted)"))
        good = os.path.join(self.bin, "avahi-daemon"); open(good, "w").close()
        self.fake_proc(502, "avahi-daemon", good)
        with mock.patch.object(C, "_botfilter", lambda: bf):
            self.conns = [tcp(("10.0.0.2", 5353), ("198.51.100.9", 5353), pid=501)]
            C._poll(first=True)
            self.conns += [tcp(("10.0.0.2", 5354), ("198.51.100.9", 5353), pid=502)]
            C._poll(first=False)
        by_pid = {e["pid"]: e for e in self.events("conn_new")}
        self.assertEqual(by_pid[501]["is_noise"], 0)
        self.assertEqual(by_pid[502]["is_noise"], 0)


class TestEndpoints(Base):
    def test_all_endpoints(self):
        self.conns = [listen("127.0.0.1", 631), tcp(("10.0.0.2", 51000), ("198.51.100.7", 443))]
        C._poll(first=True)
        t = self.client()
        for path in ["/api/traffic/live", "/api/traffic/live?noise=1", "/api/traffic/top?by=process",
                     "/api/traffic/top?by=remote", "/api/traffic/top?by=port&noise=1", "/api/traffic/top?by=country",
                     "/api/traffic/listeners", "/api/traffic/bandwidth?since=600", "/api/traffic/interfaces",
                     "/api/traffic/processes"]:
            self.assertEqual(t.get(path).status_code, 200, path)
        self.assertEqual(t.get("/api/traffic/top?by=x").status_code, 400)
        self.assertEqual(t.get("/api/traffic/top?by=remote").get_json()[0]["key"], "198.51.100.7")
        self.assertEqual(t.get("/api/traffic/live").get_json()["count"], 1)


if __name__ == "__main__":
    unittest.main()
