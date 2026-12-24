"""Demo generator: every scenario must trigger its detection rule through the normal pipeline, using safe addresses only.
Run: python tests/test_simulator.py"""
import ipaddress, os, random, sys, tempfile, time, unittest
os.environ["SENTINEL_DEMO"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import config, db
db.reset(os.path.join(tempfile.mkdtemp(), "t.db")); db.init()
from detectors import bandwidth, rules
from simulator import engine, scenarios as S
import simulate

EXPECT = {"ssh": {"ssh_bruteforce"}, "login": {"local_auth_bruteforce"}, "account": {"privilege_change"},
          "portscan": {"port_scan"}, "listener": {"new_listener"}, "c2": {"suspicious_port_outbound", "beaconing"},
          "malware": {"unusual_process_network", "blocklisted_ip"}, "dns": {"dga_like_domain", "dns_tunnel"},
          "phishing": {"phishing_domain"}, "persistence": {"persistence"}, "bandwidth": {"bandwidth_spike"}}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "192.168.50.0/24", "0.0.0.0/32")]


def clear():
    for t in ("events", "alerts"): db.conn().execute(f"DELETE FROM {t}")
    db.conn().commit()


class Scenarios(unittest.TestCase):
    @classmethod
    def setUpClass(cls): rules.start()

    def test_isolated_from_live_data(self):
        self.assertTrue(config.DATA.endswith("demo-data")); self.assertEqual(config.DEFAULTS["port"], 7778)

    def test_every_scenario_raises_its_alert(self):
        self.assertEqual(set(EXPECT), set(S.SCENARIOS))
        for sid, (_, fn) in S.SCENARIOS.items():
            if sid == "bandwidth": continue
            seen = set()
            for seed in range(25):
                clear(); fn(random.Random(seed), engine.Control())
                self.assertTrue(rules.flush(20))
                got = {a["rule"] for a in db.query_alerts()}
                self.assertTrue(got & EXPECT[sid], f"{sid} seed {seed}: expected {EXPECT[sid]}, got {got}")
                self.assertTrue(all(a["data"]["simulated"] for a in db.query_alerts()))
                seen |= got
                for e in db.query_events(limit=1000):
                    for ip in filter(None, (e["src_ip"], e["dst_ip"])):
                        self.assertTrue(any(ipaddress.ip_address(ip) in n for n in DOC_NETS), ip)
                    if e["domain"]: self.assertTrue(e["domain"].endswith(".example"), e["domain"])
            self.assertTrue(EXPECT[sid] <= seen, f"{sid}: never produced {EXPECT[sid] - seen}")

    def test_bandwidth_scenario(self):
        old = bandwidth.WINDOW, bandwidth.COOLDOWN
        try:
            bandwidth.WINDOW, bandwidth.COOLDOWN = 10.0, 0.0
            for seed in range(10):
                clear(); r, ctl = random.Random(seed), engine.Control()
                engine._history(r, ctl)
                self.assertEqual(db.query_events(kind="bandwidth_spike"), [])         # normal traffic is quiet
                S.bandwidth(r, ctl); t = time.time()
                for i in range(8): engine._metrics(*ctl.rates(r), r, t + i * 3)
                self.assertTrue(rules.flush(20))
                self.assertIn("bandwidth_spike", {a["rule"] for a in db.query_alerts()})
        finally: bandwidth.WINDOW, bandwidth.COOLDOWN = old

    def test_normal_activity_is_quiet(self):
        clear(); r = random.Random(1)
        for _ in range(300): engine._normal(r)
        self.assertTrue(rules.flush(20)); self.assertEqual(db.query_alerts(), [])


class Bandwidth(unittest.TestCase):
    def setUp(self): clear(); bandwidth.reset()
    tearDown = setUp

    def feed(self, minutes, up, down, t0=1e9):
        out = []
        for i in range(minutes * 20 + 1): out += bandwidth.observe(up, down, t0 + i * 3)
        return out, t0 + minutes * 60 + 3

    def test_needs_history_then_alerts_once(self):
        self.assertEqual(self.feed(5, 50e6, 0)[0], []); bandwidth.reset()
        _, t = self.feed(15, 50e3, 200e3)
        got, _ = self.feed(5, 40e6, 200e3, t)
        self.assertEqual([e["data"]["flow"] for e in got], ["upload"])                # cooldown: one event, not five

    def test_small_or_steady_traffic_is_ignored(self):
        _, t = self.feed(15, 1e3, 1e3); self.assertEqual(self.feed(3, 1e6, 5e6, t)[0], [])
        bandwidth.reset(); self.assertEqual(self.feed(40, 20e6, 60e6)[0], [])


class Options(unittest.TestCase):
    def test_types(self):
        self.assertEqual(simulate.parse_types("1, login,ssh", S.SCENARIOS), ["ssh", "login"])
        self.assertEqual(simulate.parse_types("ALL", S.SCENARIOS), list(S.SCENARIOS))
        for bad in ("nope", "0", "99", ","):
            with self.assertRaises(ValueError): simulate.parse_types(bad, S.SCENARIOS)

    def test_every(self):
        self.assertEqual(simulate.parse_every("20"), [20, 20]); self.assertEqual(simulate.parse_every("5-9"), [5, 9])
        for bad in ("0", "9-5", "x", "-3", "1-2-3", "nan"):
            with self.assertRaises(ValueError): simulate.parse_every(bad)


if __name__ == "__main__": unittest.main()
