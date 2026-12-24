"""W7 UI regression tests (audit A3-11, A3-12). Runs the Overview view in headless Chrome against a stubbed
fetch (tests/ui/overview_coverage.html, file://) — no server, no network, no DB. Skipped if Chrome is missing."""
import html, json, os, re, shutil, subprocess, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HARNESS = os.path.join(ROOT, "tests", "ui", "overview_coverage.html")
CHROME = next((shutil.which(c) for c in ("google-chrome", "chromium", "chromium-browser") if shutil.which(c)), None)


def run(capture):
    with tempfile.TemporaryDirectory() as prof:
        url = "file://" + HARNESS + ("?capture=1" if capture else "")
        out = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run",
                              f"--user-data-dir={prof}", "--allow-file-access-from-files", "--virtual-time-budget=4000",
                              "--dump-dom", url], capture_output=True, text=True, timeout=60).stdout
    m = re.search(r'<pre id="RESULT">(.*?)</pre>', out, re.S)
    assert m, "harness produced no RESULT"
    return json.loads(html.unescape(m.group(1)))


@unittest.skipUnless(CHROME, "headless Chrome not available")
class OverviewCoverage(unittest.TestCase):
    def test_capture_off_is_not_an_all_clear(self):  # A3-11 auditor scenario
        r = run(capture=False)
        self.assertEqual(r["dns"].strip(), "n/a", r)                       # not "0"
        self.assertIn("not an all-clear", r["attn"], r)                    # no green "nothing needs attention"
        self.assertNotIn("Nothing needs your attention", r["attn"], r)
        self.assertIn("Packet capture", r["cov"], r)
        self.assertIn("setup_capture.sh", r["warn"], r)
        self.assertIn("coverage is partial", r["alerts_d"], r)
        self.assertIn("cannot see", r["warn"], r)                          # A3-12 blind spots on Overview

    def test_healthy_host_shows_all_clear(self):
        r = run(capture=True)
        self.assertEqual(r["dns"].strip(), "0", r)
        self.assertIn("Nothing needs your attention", r["attn"], r)
        self.assertNotIn("Partial visibility", r["warn"], r)


if __name__ == "__main__":
    unittest.main()
