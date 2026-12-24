"""Unit tests for collectors.sniffer (no root needed). Run: .venv/bin/python tests/test_sniffer.py"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scapy.layers.inet import IP, UDP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.dns import DNS, DNSQR, DNSRR
from collectors import sniffer as S


class FakeLocal(S.LocalAddrs):
    def __init__(self):
        super().__init__(); self.addrs = {"192.168.50.70", "10.5.0.2"}; self._ts = time.time()


def mk():
    out, upd = [], []
    eng = S.Engine(FakeLocal(), lambda kind, key, p, now: out.append((kind, key, p)), lambda i, d: upd.append((i, d)))
    return eng, out, upd


def q(name, qid=1, src="192.168.50.70", dst="1.1.1.1", qtype="A"):
    return IP(src=src, dst=dst) / UDP(sport=40000, dport=53) / DNS(id=qid, rd=1, qd=DNSQR(qname=name, qtype=qtype))


def r(name, qid=1, src="192.168.50.70", dst="1.1.1.1", an=None, rcode=0):
    return (IP(src=dst, dst=src) / UDP(sport=53, dport=40000) /
            DNS(id=qid, qr=1, rcode=rcode, qd=DNSQR(qname=name), an=an))


def test_parse():
    k, p = S.parse_packet(IP(bytes(q("Example.COM."))))
    assert k == "dns" and p["domain"] == "example.com" and p["qr"] == 0 and p["qtype"] == "A"
    k, p = S.parse_packet(IP(bytes(r("example.com", an=[DNSRR(rrname="example.com", type="CNAME", rdata="Cdn.Example.NET."),
                                         DNSRR(rrname="cdn.example.net", type="A", rdata="93.184.216.34")]))))
    assert p["rcode"] == "NOERROR"
    assert p["answers"] == [{"type": "CNAME", "value": "cdn.example.net"}, {"type": "A", "value": "93.184.216.34"}], p
    k, p = S.parse_packet(IP(bytes(r("nope.invalid", rcode=3))))
    assert p["rcode"] == "NXDOMAIN" and p["answers"] == []
    k, p = S.parse_packet(IPv6(src="::1", dst="::1") / TCP(sport=5, dport=22, flags="S"))
    assert k == "syn" and p["dst_port"] == 22
    assert S.parse_packet(IP() / TCP(flags="SA")) is None
    assert S.parse_packet(IP() / UDP(sport=1, dport=2)) is None


def test_match_dedupe_timeout():
    eng, out, upd = mk()
    t = 1000.0
    eng.on_packet(q("a.com", 7), t)
    eng.on_packet(q("a.com", 7), t)                     # duplicate sighting (lo/multi-iface) ignored
    eng.on_packet(r("a.com", 7, an=DNSRR(rrname="a.com", rdata="1.2.3.4")), t + 0.1)
    assert len(out) == 1 and out[0][2]["answers"] == [{"type": "A", "value": "1.2.3.4"}] and out[0][2]["rcode"] == "NOERROR"
    eng.dns_dd[out[0][1]]["id"] = 42                     # as the worker would after insert
    # stub query from 127.0.0.1 -> 127.0.0.53 for same domain: same host -> deduped
    eng.on_packet(q("a.com", 8, src="127.0.0.1", dst="127.0.0.53", qtype="AAAA"), t + 1)
    eng.on_packet(r("a.com", 8, src="127.0.0.1", dst="127.0.0.53",
                    an=DNSRR(rrname="a.com", type="AAAA", rdata="::1")), t + 1.01)
    assert len(out) == 1
    eng.flush(t + 2)
    assert upd and upd[0][0] == 42 and '"count": 2' in upd[0][1] and "::1" in upd[0][1]
    # timeout: query with no response emitted after 3s with rcode None
    eng.on_packet(q("slow.org", 9), t + 3)
    eng.tick(t + 4); assert len(out) == 1
    eng.tick(t + 6.1); assert len(out) == 2 and out[1][2]["rcode"] is None
    # after dedupe window -> new event
    eng.on_packet(q("a.com", 10), t + 70); eng.on_packet(r("a.com", 10), t + 70.1)
    assert len(out) == 3


def test_syn():
    eng, out, _ = mk()
    syn = IP(src="203.0.113.9", dst="192.168.50.70") / TCP(sport=4444, dport=22, flags="S")
    eng.on_packet(syn, 1.0); eng.on_packet(syn, 2.0)
    assert len(out) == 1 and out[0][0] == "syn" and eng.syn_dd[out[0][1]]["data"]["count"] == 2
    eng.on_packet(IP(src="192.168.50.70", dst="8.8.8.8") / TCP(dport=443, flags="S"), 3.0)      # outbound
    eng.on_packet(IP(src="127.0.0.1", dst="127.0.0.1") / TCP(dport=7777, flags="S"), 3.0)      # local
    assert len(out) == 1
    eng.on_packet(syn, 40.0); assert len(out) == 2


def test_syn_enrichment():
    """syn_in is inserted immediately; rDNS arrives off-path, then the row is updated + re-classified."""
    import json, tempfile, types
    from core import db
    db.DB_PATH = os.path.join(tempfile.mkdtemp(), "t.db"); db._local.c = None; db.init()
    calls = []
    def lookup_ip(ip, online=False):
        calls.append(ip); time.sleep(0.3)
        return {"rdns": "scanner-07.ch1.census.shodan.io", "rdns_verified": True, "org": None, "asn": None,
                "tags": []}
    fake = types.SimpleNamespace(is_bad_ip=lambda ip: [], country=lambda ip: "US", is_tor=lambda ip: False,
                                 lookup_ip=lookup_ip)
    real_mod = S._mod
    S._mod = lambda n: fake if n == "intel.reputation" else real_mod(n)
    from core import config
    real_get = config.get                     # syn_rdns defaults to False (privacy); opt in for this test
    config.get = lambda k, d=None: True if k == "syn_rdns" else real_get(k, d)
    try:
        S._engine = S.Engine(FakeLocal(), lambda *a: None, lambda *a: None)
        p = {"src_ip": "198.20.69.74", "dst_ip": "192.168.50.70", "src_port": 5555, "dst_port": 8443, "iface": "wlo1"}
        key = (p["src_ip"], p["dst_port"]); t0 = time.time()
        S._engine.syn_dd[key] = {"id": None, "ts": t0, "dirty": False, "data": {"iface": "wlo1", "count": 1}}
        S._insert("syn", key, p, t0)
        assert time.time() - t0 < 0.25, "insert must not wait for rDNS"
        ev = db.query_events(kind="syn_in", include_noise=True)[0]
        assert ev["is_noise"] == 0 and ev["data"]["country"] == "US" and "rdns" not in ev["data"], ev
        for _ in range(50):
            ev = db.query_events(kind="syn_in", include_noise=True)[0]
            if ev["data"].get("enriched"): break
            time.sleep(0.1)
        assert ev["data"]["rdns"].endswith("shodan.io") and ev["is_noise"] == 1, ev
        assert "scanner" in ev["data"]["noise_reason"], ev
        assert S._engine.syn_dd[key]["data"]["rdns"].endswith("shodan.io")   # flush won't clobber enrichment
        # second SYN from same IP (new port) uses the cache: enriched inline, no new lookup
        p2 = dict(p, dst_port=22); k2 = (p2["src_ip"], 22)
        S._engine.syn_dd[k2] = {"id": None, "ts": t0, "dirty": False, "data": {"iface": "wlo1", "count": 1}}
        S._insert("syn", k2, p2, time.time())
        ev2 = [e for e in db.query_events(kind="syn_in", include_noise=True) if e["dst_port"] == 22][0]
        assert ev2["is_noise"] == 1 and ev2["data"]["enriched"] and calls == ["198.20.69.74"], (ev2, calls)
    finally:
        S._mod = real_mod; config.get = real_get


def test_resolved_stub_not_double_counted():
    """A2-04: app->127.0.0.53 (lo) + resolved->upstream (wlo1) for ONE lookup must count once."""
    eng, out, upd = mk()
    t = 5000.0
    eng.on_packet(q("news.example", 21, src="127.0.0.1", dst="127.0.0.53"), t)            # app -> stub
    eng.on_packet(q("news.example", 22, src="192.168.50.70", dst="1.1.1.1"), t + 0.01)     # resolved -> upstream
    eng.on_packet(r("news.example", 22, src="192.168.50.70", dst="1.1.1.1",
                    an=DNSRR(rrname="news.example", rdata="5.6.7.8")), t + 0.05)
    eng.on_packet(r("news.example", 21, src="127.0.0.1", dst="127.0.0.53",
                    an=DNSRR(rrname="news.example", rdata="5.6.7.8")), t + 0.06)
    eng.tick(t + 10)                                                                          # nothing left pending
    assert len(out) == 1 and eng.dns_dd[out[0][1]]["data"]["count"] == 1, (out, eng.dns_dd)
    assert eng.stats["forwarded"] == 1 and not eng.pending
    # NordVPN path: upstream over nordlynx to the VPN resolver, response first -> still one
    eng.on_packet(q("vpn.example", 31, src="127.0.0.1", dst="127.0.0.53"), t + 1)
    eng.on_packet(q("vpn.example", 32, src="10.5.0.2", dst="198.51.100.53"), t + 1.02)
    eng.on_packet(r("vpn.example", 32, src="10.5.0.2", dst="198.51.100.53"), t + 1.05)
    eng.on_packet(r("vpn.example", 31, src="127.0.0.1", dst="127.0.0.53"), t + 1.06)
    assert len(out) == 2 and eng.dns_dd[out[1][1]]["data"]["count"] == 1
    # direct query to an external resolver (dig @8.8.8.8, no stub query) is counted
    eng.on_packet(q("direct.example", 41, dst="8.8.8.8"), t + 2); eng.on_packet(r("direct.example", 41, dst="8.8.8.8"), t + 2.1)
    assert len(out) == 3
    # a cached answer (stub only, no upstream) is counted; a 2nd real lookup in the window counts 2
    eng.dns_dd[out[0][1]]["id"] = 7
    eng.on_packet(q("news.example", 23, src="127.0.0.1", dst="127.0.0.53"), t + 20)
    eng.on_packet(r("news.example", 23, src="127.0.0.1", dst="127.0.0.53"), t + 20.01)
    assert eng.dns_dd[out[0][1]]["data"]["count"] == 2


def test_transit_dns_ignored():
    eng, out, _ = mk()
    eng.on_packet(q("x.example", 1, src="192.168.50.99", dst="192.168.50.1"), 1.0)
    eng.on_packet(r("x.example", 1, src="192.168.50.99", dst="192.168.50.1"), 1.1)
    assert out == [] and eng.stats["ignored_transit"] == 1


def test_spoofed_dns_flood_rate_limited():
    """A1-10: café-Wi-Fi attacker sprays random qnames from spoofed sources -> bounded rows + one flood summary."""
    import random
    eng, out, _ = mk()
    t = 10000.0
    for i in range(2000):                       # same /24, rotating spoofed host addresses, inbound to us
        src = f"192.168.50.{random.randint(100, 250)}"
        eng.on_packet(IP(src=src, dst="192.168.50.70") / UDP(sport=1000 + i % 50000, dport=53) /
                      DNS(id=i % 65535, qd=DNSQR(qname=f"r{i}x{random.random()}.example")), t + i * 0.001)
    eng.tick(t + 10)                            # timeouts emit the queries; limiter applies
    rows = [o for o in out if o[0] == "dns"]
    assert len(rows) <= S.RL_REMOTE[0] + 1, len(rows)
    eng.tick(t + 10 + S.FLOOD_REPORT_S)
    flood = [o for o in out if o[0] == "flood"]
    assert len(flood) == 1 and flood[0][2]["dropped"] >= 1900 and flood[0][2]["top_sources"][0]["source"] == "192.168.50.0/24"
    eng.tick(t + 12 + S.FLOOD_REPORT_S)        # no new drops -> no new summary
    assert len([o for o in out if o[0] == "flood"]) == 1


def test_rotating_prefix_syn_flood_global_cap():
    """A1-10: SYNs from many /24s to random ports -> global cap bounds stored rows."""
    eng, out, _ = mk()
    t = 20000.0
    for i in range(5000):
        eng.on_packet(IP(src=f"{(i % 100) + 1}.{i // 100}.9.9", dst="192.168.50.70") /   # 1-100: no 127/8 loopback
                      TCP(sport=40000, dport=1 + i, flags="S"), t + i * 0.0001)
    syn = [o for o in out if o[0] == "syn"]
    assert len(syn) <= S.RL_GLOBAL[0] + 5, len(syn)
    assert eng.stats["rate_limited"] >= 5000 - len(syn) - 1


def test_daily_ceiling():
    eng, out, _ = mk()
    eng.hours[int(30000.0 // 3600)] = S.DAILY_CEILING
    eng.on_packet(IP(src="203.0.113.1", dst="192.168.50.70") / TCP(dport=22, flags="S"), 30000.0)
    assert out == [] and eng.flood["reasons"] == {"daily_ceiling": 1}


def test_local_host_budget_larger():
    eng, out, _ = mk()
    for i in range(250):                        # browser page load: many distinct names from this host
        eng.on_packet(q(f"d{i}.example", i), 1.0 + i * 0.001)
        eng.on_packet(r(f"d{i}.example", i), 1.0 + i * 0.001)
    assert len(out) == 250


def test_tcp53_and_dot():
    """A1-20: DNS over TCP/53 parsed; outbound DoT (853) flagged as an encrypted-DNS blind spot."""
    from scapy.layers.dns import DNSTCP
    pk = IP(bytes(IP(src="192.168.50.70", dst="9.9.9.9") / TCP(sport=5555, dport=53, flags="PA") /
                  DNSTCP(id=3, qd=DNSQR(qname="tcp.example"))))
    k, p = S.parse_packet(pk)
    assert k == "dns" and p["domain"] == "tcp.example" and p["transport"] == "tcp"
    eng, out, _ = mk()
    eng.on_packet(pk, 1.0); eng.tick(5.0)
    assert out and out[0][0] == "dns" and out[0][2]["transport"] == "tcp"
    dot = IP(src="192.168.50.70", dst="1.1.1.1") / TCP(sport=5000, dport=853, flags="S")
    eng.on_packet(dot, 6.0); eng.on_packet(dot, 7.0)
    d = [o for o in out if o[0] == "dot"]
    assert len(d) == 1 and d[0][2]["dst_ip"] == "1.1.1.1" and eng.dot_dd[d[0][1]]["data"]["count"] == 2


def test_reclassify_not_counted():
    """A2-16: re-classifying an enriched syn_in must not bump botfilter stats."""
    from detectors import botfilter as bf
    ev = {"source": "sniffer", "kind": "syn_in", "direction": "in", "src_ip": "203.0.113.5", "dst_ip": "192.168.50.70",
          "dst_port": 22, "data": {}}
    before = bf.stats()["total"]
    S._reclassify(bf, ev)
    assert bf.stats()["total"] == before
    bf.classify(ev)
    assert bf.stats()["total"] == before + 1


def test_flood_insert_and_alert():
    import tempfile
    from core import db
    db.DB_PATH = os.path.join(tempfile.mkdtemp(), "f.db"); db._local.c = None; db.init()
    S._engine = S.Engine(FakeLocal(), lambda *a: None, lambda *a: None)
    s = {"dropped": 1234, "since": 1.0, "until": 61.0, "by_kind": {"dns": 1234}, "reasons": {"per_source": 1234},
         "top_sources": [{"source": "192.168.50.0/24", "dropped": 1234}]}
    S._insert("flood", None, s, time.time()); S._insert("flood", None, s, time.time())
    evs = db.query_events(kind="sniffer_flood", include_noise=True)
    al = db.query_alerts()
    assert len(evs) == 2 and evs[0]["severity"] == 3 and "1234" in evs[0]["summary"]
    assert len(al) == 1 and al[0]["rule"] == "sniffer_flood" and al[0]["entity"] == "192.168.50.0/24" and al[0]["count"] == 2
    st = S.dns_query_stats(0)
    assert st["queries"] == 0


def test_capture_not_promiscuous():
    """A1-11: the capture must never enable promiscuous mode (mocked scapy; no real socket opened)."""
    import scapy.all as sa, scapy.arch.common as sc
    calls = {}
    class FakeSock:
        def close(self): pass
    class FakeSniffer:
        def __init__(self, **kw): calls["sniffer"] = kw
        def start(self): pass
    orig = (sa.AsyncSniffer, sc.compile_filter, sa.conf.L2listen, sa.conf.sniff_promisc)
    try:
        sa.AsyncSniffer = FakeSniffer
        sc.compile_filter = lambda *a, **k: None
        sa.conf.L2listen = lambda **kw: calls.setdefault("listen", kw) and FakeSock()
        sa.conf.sniff_promisc = True
        sn, ok = S._open_sniffer(["lo"])
        assert ok == ["lo"]
        assert sa.conf.sniff_promisc is False or sa.conf.sniff_promisc == 0
        assert calls["listen"].get("promisc") is False
        assert calls["sniffer"].get("promisc") is False
    finally:
        sa.AsyncSniffer, sc.compile_filter, sa.conf.L2listen, sa.conf.sniff_promisc = orig


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("ok", n)
