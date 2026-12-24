"""W8 UI regression tests (audit A3-01, A3-07, A3-10, A3-13; round 2: A3-09, A3-14, A3-17, A3-02 UI, A1-12 UI). Runs alerts/logins/investigate/settings in headless
Chrome against a stubbed, recording fetch (tests/ui/w8_fixes.html, file://) — no server, no network, no DB.
Skipped if Chrome is missing."""
import html, json, os, re, shutil, subprocess, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HARNESS = os.path.join(ROOT, "tests", "ui", "w8_fixes.html")
CHROME = next((shutil.which(c) for c in ("google-chrome", "chromium", "chromium-browser") if shutil.which(c)), None)
_R = None


def result():
    global _R
    if _R is None:
        with tempfile.TemporaryDirectory() as prof:
            out = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run",
                                  f"--user-data-dir={prof}", "--allow-file-access-from-files", "--virtual-time-budget=40000",
                                  "--dump-dom", "file://" + HARNESS], capture_output=True, text=True, timeout=180).stdout
        m = re.search(r'<pre id="RESULT">(.*?)</pre>', out, re.S)
        assert m, "harness produced no RESULT"
        _R = json.loads(html.unescape(m.group(1)))
        assert "error" not in _R, _R.get("error")
    return _R


@unittest.skipUnless(CHROME, "headless Chrome not available")
class W8Fixes(unittest.TestCase):
    def test_a3_01_link_navigation_is_offline(self):
        r = result()
        self.assertEqual(len(r["nav_phish"]), 1, r["nav_phish"])
        self.assertFalse(r["nav_phish"][0]["deep"])                      # clicking a link never contacts the target
        self.assertTrue(r["deep_button"])
        self.assertIn("contacts the target", r["deep_section"])

    def test_a3_01_deep_is_explicit_and_strips_query(self):
        r = result()
        deep = [b for b in r["after_click_phish"] if b["deep"]]
        self.assertEqual(len(deep), 1, r["after_click_phish"])
        self.assertNotIn("victim123", deep[0]["target"])                 # victim token not sent by default
        self.assertNotIn("#frag", deep[0]["target"])

    def test_a3_01_back_navigation_does_not_rerun_deep(self):
        r = result()
        self.assertEqual(sum(1 for b in r["after_back_phish"] if b["deep"]), 1, r["after_back_phish"])
        self.assertFalse(r["after_back_phish"][-1]["deep"])

    def test_a3_07_listener_fp_uses_baseline(self):
        r = result()
        self.assertTrue(r["fp_base"]); self.assertTrue(r["baseline_btn"])
        self.assertIsNone(r["fp_pat"])                                   # no dead-end "port:4445" allowlist pattern
        self.assertEqual(r["baseline_calls"], [{"port": 4445, "proto": "tcp"}])
        self.assertEqual(r["allow_calls"], 0)
        self.assertTrue(any(p.get("status") == "closed" for p in r["patch_calls"]), r["patch_calls"])

    def test_a3_10_offline_feeds_surfaced(self):
        r = result()
        self.assertIn("Offline mode", r["feeds_text"])
        self.assertIn("frozen", r["feeds_text"])
        self.assertTrue(r["refresh_disabled"])
        self.assertTrue(r["feed_age_flag"])                              # 10-day-old feed flagged
        self.assertNotIn("fully offline", r["online_state"] + r["privacy"])
        self.assertIn("Deep checks", r["privacy"]); self.assertIn("Reverse DNS", r["privacy"])

    def test_a3_13_hidden_sudo_is_counted_and_showable(self):
        r = result()
        self.assertIn("2 automated", r["sudo_sub"])
        self.assertEqual(r["sudo_rows_default"], 1)
        self.assertIn("+2 automated hidden", r["sudo_kpi_d"])
        self.assertEqual(r["sudo_rows_all"], 3)
        self.assertTrue(r["sudo_noise_req"])

    # ---- round 2 ----
    def test_a3_09_effective_settings_shown(self):
        r = result()
        self.assertIn("ON", r["eff_syn"]); self.assertIn("OFF", r["eff_feed"])
        self.assertIn("retention_days", r["eff_text"]); self.assertIn("keyring", r["eff_text"])
        self.assertIn("syn_rdns: on", r["privacy2"])

    def test_w5_extras_settings(self):
        r = result()
        self.assertTrue(r["abusech_field"]); self.assertIn("mirror", r["prov"])

    def test_a3_17_ptr_is_opt_in_and_contacts_listed(self):
        r = result()
        self.assertEqual(len(r["ip_calls1"]), 1, r["ip_calls1"])
        self.assertIn("rdns=0", r["ip_calls1"][0])                       # default: no PTR query
        self.assertTrue(r["rdns_btn"])
        self.assertIn("none", r["contacted1"])
        self.assertEqual(len(r["ip_calls2"]), 2, r["ip_calls2"])
        self.assertNotIn("rdns=0", r["ip_calls2"][1])                    # explicit click -> PTR
        self.assertIn("PTR query", r["contacted2"])
        self.assertNotIn("fully offline", r["privacy2"])

    def test_a3_02_wrapper_url_uses_entity_and_via(self):
        r = result()
        self.assertIn("verify-account.xyz", r["wrap_banner"]); self.assertIn("via www.google.com", r["wrap_banner"])
        self.assertIn(8, r["wrap_related"]); self.assertNotIn(9, r["wrap_related"])   # not the google.com alert

    def test_a3_02_alert_allowlist_prefill(self):
        r = result()
        self.assertEqual(r["a8_pat"], "verify-account.xyz")
        self.assertIn("via www.google.com", r["a8_via"])
        self.assertIsNone(r["a9_pat"])                                   # legit brand domain never pre-filled
        self.assertIn("google.com", r["a9_legit"])

    def test_a1_12_allowlist_preview_and_400(self):
        r = result()
        self.assertIn("12", r["a8_preview"])
        self.assertIn("match-all", r["a8_err"])
        self.assertEqual(r["a8_fp_patched"], 0)                          # refused pattern -> dialog stays open
        self.assertIn("match-all", r["st_al_err"]); self.assertEqual(r["st_al_saved"], 0)

    def test_a3_14_resolved_and_runbook(self):
        r = result()
        self.assertTrue(r["a8_resolved_btn"]); self.assertIn("resolved", r["a8_resolved"])
        self.assertIn("Verify", r["a8_runbook"]); self.assertIn("RUNBOOK.md", r["a8_runbook"])

    def test_a3_14_history_rendered_escaped_and_updated(self):
        r = result()
        self.assertEqual(r["h_rows"], 3)
        self.assertIn("<img src=x id=pwn onerror=alert(1)>", r["h_text"])   # shown as text...
        self.assertFalse(r["h_injected"])                                    # ...never as markup
        self.assertTrue(r["h_details"])                                      # long note truncated, expandable
        self.assertEqual(r["h_rows_after"], 4)                               # updated from the PATCH response
        self.assertIn("saved-note-xyz", r["h_text_after"])
        self.assertIn("at most 20000 characters", r["h_notes_err"])          # 400 text surfaced


def _js(name):
    with open(os.path.join(ROOT, "static", "js", name)) as f: return f.read()


class W8DataDrift(unittest.TestCase):
    """Static copies in alerts.js must match their Python / docs source of truth."""
    def test_legit_list_matches_brands(self):
        import sys; sys.path.insert(0, ROOT)
        from phishing import brands
        m = re.search(r"W8\.LEGIT = new Set\(\[(.*?)\]\);", _js("alerts.js"), re.S)
        self.assertTrue(m)
        self.assertEqual(set(re.findall(r"'([^']+)'", m.group(1))), set(brands.legit_domains()))

    def test_runbook_covers_rules(self):
        js = _js("alerts.js")
        m = re.search(r"W8\.RUNBOOK = \{(.*?)\n  \};", js, re.S); self.assertTrue(m)
        have = set(re.findall(r"^\s*([a-z_]+): \[", m.group(1), re.M))
        with open(os.path.join(ROOT, "docs", "RUNBOOK.md")) as f: md = f.read()
        want = set()
        for row in re.findall(r"^\| ([a-z_ /]+) \|", md, re.M):
            for part in row.split("/"):
                part = part.strip()
                if part.startswith("_"): part = row.split("_")[0] + part   # "blocklisted_ip / _domain"
                if part and part != "rule": want.add(part)
        self.assertFalse(want - have, want - have)
        rules_ids = {"ssh_bruteforce", "local_auth_bruteforce", "privilege_change", "port_scan", "blocklisted_ip",
                     "blocklisted_domain", "new_listener", "suspicious_port_outbound", "beaconing", "dga_like_domain",
                     "phishing_domain", "unusual_process_network", "phishing_analysis", "dns_tunnel"}   # detectors.rules.RULES
        self.assertFalse(rules_ids - have, rules_ids - have)


if __name__ == "__main__":
    unittest.main()
