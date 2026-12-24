"""Regression tests for the `soc` launcher capture-interpreter selection (audit A1-11). No root needed.
Run: .venv/bin/python tests/test_soc_launcher.py"""
import os, re, subprocess, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = open(os.path.join(ROOT, "soc")).read()
FUNC = re.search(r"^capture_py\(\)\{.*?^\}", SRC, re.S | re.M).group(0)

def pick(cap_bin):
    script = f'DIR={ROOT!r}\nCAP_BIN={cap_bin!r}\n' + re.search(r"^VENV_VER=.*$", SRC, re.M).group(0) + "\n" \
             + re.search(r"^SITE=.*$", SRC, re.M).group(0) + "\n" + FUNC + '\ncapture_py'
    return subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=20).stdout.strip()

def test_missing_binary_falls_back():
    assert pick("/usr/local/lib/sentinel/does-not-exist") == ""

def test_user_owned_binary_rejected():
    d = tempfile.mkdtemp(); p = os.path.join(d, "python3-capture")
    os.symlink("/usr/bin/python3", p + ".lnk"); open(p, "w").write("#!/bin/sh\n"); os.chmod(p, 0o700)
    assert pick(p) == "" and pick(p + ".lnk") == ""

def test_root_owned_without_capability_rejected():
    real = os.path.realpath("/usr/bin/python3")
    assert pick(real) == ""            # root-owned, right version, but no cap_net_raw

def test_capability_but_not_python_rejected():
    assert pick("/usr/bin/ping") == ""  # root-owned + cap_net_raw=ep, but version check fails

def test_launch_uses_isolated_site_flag_and_site_path():
    assert 'PYTHONPATH="$SITE" exec setsid "$cap" -s app.py' in SRC
    assert "/usr/sbin/getcap" in SRC and "pip" not in FUNC

if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("ok", n)
