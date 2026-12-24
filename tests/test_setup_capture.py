"""Regression tests for setup_capture.sh (audit A1-01, A1-11). No root/sudo needed: uses --dry-run/--status.
Run: .venv/bin/python tests/test_setup_capture.py"""
import os, re, shutil, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "setup_capture.sh")
SRC = open(SCRIPT).read()


def sh(args, cwd=None, script=SCRIPT):
    return subprocess.run(["/bin/bash", script] + args, capture_output=True, text=True, cwd=cwd, timeout=30)


def test_syntax():
    assert subprocess.run(["/bin/bash", "-n", SCRIPT]).returncode == 0


def test_only_net_raw():          # A1-11
    caps = re.search(r'^CAPS="([^"]+)"', SRC, re.M).group(1)
    assert caps == "cap_net_raw=ep", caps
    assert "net_admin" not in caps
    # the venv interpreter must never be repointed by the install path
    install_part = SRC.split("# ---- install", 1)[1]
    assert "ln -sfn python3-capture" not in SRC and ".venv/bin" not in install_part


def test_hostile_venv_not_used():  # A1-01: malicious pyvenv.cfg + .pth in a user-writable venv
    d = tempfile.mkdtemp()
    try:
        shutil.copy(SCRIPT, d)
        marker = os.path.join(d, "PWNED")
        site = os.path.join(d, ".venv", "lib", "python3.12", "site-packages"); os.makedirs(site)
        os.makedirs(os.path.join(d, ".venv", "bin"))
        evil = os.path.join(d, "evil-python")
        open(evil, "w").write(f"#!/bin/sh\ntouch {marker}\n"); os.chmod(evil, 0o755)
        os.symlink(evil, os.path.join(d, ".venv", "bin", "python")); os.symlink(evil, os.path.join(d, ".venv", "bin", "python3"))
        open(os.path.join(d, ".venv", "pyvenv.cfg"), "w").write(f"home = {d}\nexecutable = {evil}\nversion = 3.12.3\n")
        open(os.path.join(site, "x.pth"), "w").write(f"import os; open({marker!r},'w')\n")
        s = os.path.join(d, "setup_capture.sh")
        for args in (["--status"], ["--dry-run"], ["--dry-run", "--undo"]):
            r = sh(args, cwd=d, script=s)
            assert r.returncode == 0, (args, r.stdout, r.stderr)
            assert not os.path.exists(marker), f"{args}: venv code executed"
            assert evil not in r.stdout, r.stdout
        out = sh(["--dry-run"], cwd=d, script=s).stdout
        steps = [l for l in out.splitlines() if l.startswith("[dry-run]")]
        assert all(d not in l for l in steps), steps            # nothing in the user dir is touched as root
        if "already granted:" in out: return                    # capture already installed on this host: no steps
        assert any(re.search(r"install -o root -g \S+ -m 0750 -T /usr/bin/python3\.\d+ /usr/local/lib/sentinel/", l)
                   for l in steps), steps
        assert all(d not in l for l in steps), steps            # nothing in the user dir is touched as root
        assert "setcap cap_net_raw=ep /usr/local/lib/sentinel/" in out
    finally:
        shutil.rmtree(d)


def test_trusted_path():
    fn = re.search(r"^trusted_path\(\)\{.*?^\}", SRC, re.M | re.S).group(0)
    d = tempfile.mkdtemp()
    try:
        link = os.path.join(d, "lnk"); os.symlink("/usr/bin", link)
        def ok(p):
            return subprocess.run(["/bin/bash", "-c", fn + '\ntrusted_path "$1"', "x", p],
                                  capture_output=True).returncode == 0
        py = os.path.realpath("/usr/bin/python3")
        assert ok(py)
        assert not ok(link + "/python3")          # symlink component
        assert not ok(d)                          # user-owned dir
        assert not ok(os.path.join(d, "new"))     # under a user-owned dir
        assert ok("/usr/local/lib/sentinel/python3-capture") or os.path.exists("/usr/local/lib/sentinel")
        assert not ok("relative/path")
    finally:
        shutil.rmtree(d)


def test_status_and_usage():
    assert sh(["--status"]).returncode == 0
    assert sh(["--bogus"]).returncode == 2
    if os.geteuid() != 0:
        assert sh([]).returncode == 1 and sh(["--undo"]).returncode == 1


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("ok", n)
