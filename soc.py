#!/usr/bin/env python3
"""SENTINEL launcher for Windows, macOS and Linux: soc [start|open|stop|restart|status|logs|demo]
On Linux the `soc` shell script handles the live dashboard (it also knows about packet capture) and calls this for `demo`."""
import os, secrets, subprocess, sys, time, urllib.error, urllib.request, webbrowser

ROOT = os.path.dirname(os.path.abspath(__file__))
WIN = os.name == "nt"
VENV_PY = os.path.join(ROOT, ".venv", "Scripts" if WIN else "bin", "python.exe" if WIN else "python")
CMD = ".\\soc.cmd" if WIN else "./soc"


class Server:
    """One dashboard process: the live one, or the demo with its own data folder and port."""
    def __init__(self, demo=False):
        self.demo = demo
        self.name = "SENTINEL demo" if demo else "SENTINEL"
        self.env = {**os.environ, "PYTHONUTF8": "1"}
        self.env.pop("SENTINEL_DEMO", None)
        if demo: self.env["SENTINEL_DEMO"] = "1"
        self.data = os.path.join(ROOT, "demo-data" if demo else "data")
        self.pidfile = os.path.join(self.data, "soc.pid")
        self.out = os.path.join(self.data, "soc.out")
        port = 7778 if demo else 7777
        try:
            import json
            with open(os.path.join(self.data, "config.json"), encoding="utf-8") as f: port = int(json.load(f).get("port", port))
        except (OSError, ValueError): pass
        # Cookies are shared between ports of one host name, so the demo uses "localhost" and the live app "127.0.0.1":
        # opening one never logs you out of the other.
        self.url = f"http://{'localhost' if demo else '127.0.0.1'}:{port}"
        self.probe = f"http://127.0.0.1:{port}/api/summary"

    def process(self):
        """psutil.Process of our running server, or None (guards against a stale pid file)."""
        import psutil
        try:
            with open(self.pidfile) as f: p = psutil.Process(int(f.read()))
            args = [os.path.basename(a) for a in p.cmdline()]
            if "app.py" in args and os.path.realpath(p.cwd()) == os.path.realpath(ROOT): return p
        except (OSError, ValueError, psutil.Error): pass
        return None

    def answers(self):
        try: urllib.request.urlopen(self.probe, timeout=2); return True
        except urllib.error.HTTPError as e: return e.code == 401          # up, and asking for a login
        except OSError: return False

    def start(self):
        p = self.process()
        if p: print(f"{self.name} already running ({self.url})"); return True
        os.makedirs(self.data, mode=0o700, exist_ok=True)
        kw = {"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP} if WIN else {"start_new_session": True}
        with open(self.out, "wb") as out:
            child = subprocess.Popen([VENV_PY, "app.py"], cwd=ROOT, env=self.env, stdin=subprocess.DEVNULL, stdout=out, stderr=out, **kw)
        for _ in range(120):
            if child.poll() is not None: break
            if self.process() and self.answers():
                print(f"{self.name} started: {self.url}"); return True
            time.sleep(0.25)
        print(f"{self.name} failed to start. Last lines of {self.out}:", file=sys.stderr)
        with open(self.out, encoding="utf-8", errors="replace") as f: sys.stderr.writelines(f.readlines()[-20:])
        return False

    def stop(self):
        import psutil
        p = self.process()
        if not p: print(f"{self.name} is not running"); return
        p.terminate()
        try: p.wait(10)
        except psutil.TimeoutExpired: p.kill(); p.wait(5)
        try: os.remove(self.pidfile)
        except OSError: pass
        print(f"{self.name} stopped")

    def open(self):
        """Write a one-time login token (120 s, single use) and open the browser with it."""
        t = secrets.token_urlsafe(30); path = os.path.join(self.data, ".login_token")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f: f.write(t)
        link = f"{self.url}/login?t={t}"
        print(f"Opening your browser. If nothing opens, use this link within 2 minutes (it works once):\n  {link}")
        try: webbrowser.open(link)
        except webbrowser.Error: pass


def logs(s):
    path = os.path.join(s.data, "soc.log")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f.readlines()[-30:]: print(line, end="")
            while True:
                line = f.readline()
                if line: print(line, end="", flush=True)
                else: time.sleep(0.5)
    except FileNotFoundError: print("No log yet.")
    except KeyboardInterrupt: pass


def main(argv):
    if not os.path.exists(VENV_PY):
        print("Not installed yet. Run " + ("install.ps1" if WIN else "./install.sh") + " first (see README.md).", file=sys.stderr); return 1
    if os.path.realpath(sys.prefix) != os.path.realpath(os.path.join(ROOT, ".venv")):
        return subprocess.call([VENV_PY, os.path.join(ROOT, "soc.py"), *argv])
    cmd, rest = (argv[0], argv[1:]) if argv else ("start", [])
    s = Server()
    if cmd == "demo":
        import simulate
        return simulate.main(rest)
    if cmd in ("start", "restart"):
        if cmd == "restart": s.stop()
        if not s.start(): return 1
        if "--no-open" not in rest: s.open()
    elif cmd == "open":
        if s.process(): s.open()
        else: print(f"Not running. Use: {CMD}"); return 1
    elif cmd == "stop": s.stop()
    elif cmd == "status": print(f"running: {s.url}" if s.process() else "stopped")
    elif cmd == "logs": logs(s)
    else: print(f"usage: {CMD} [start|open|stop|restart|status|logs|demo]"); return 2
    return 0


if __name__ == "__main__": sys.exit(main(sys.argv[1:]))
