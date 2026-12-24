#!/usr/bin/env python3
"""Random alert generator. Starts a separate demo dashboard and feeds it the kinds of alert you choose.

  soc demo                               ask what to generate
  soc demo --types ssh,login,bandwidth   only these
  soc demo --types all --every 5-15      a new incident every 5 to 15 seconds
  soc demo --types ssh --count 3         three incidents, then only normal background activity
  soc demo --list | --status | --stop | --reset

It never touches the live dashboard: demo data is kept in demo-data/ and served on port 7778."""
import argparse, json, os, shutil, sys, uuid
import soc


def parse_types(text, known):
    if text.strip().lower() in ("", "all"): return list(known)
    names, out = list(known), []
    for part in text.replace(" ", ",").split(","):
        part = part.strip().lower()
        if not part: continue
        if part.isdigit() and 1 <= int(part) <= len(names): part = names[int(part) - 1]
        if part not in known: raise ValueError(f"unknown type '{part}' (choose from: {', '.join(names)})")
        if part not in out: out.append(part)
    if not out: raise ValueError("no types given")
    return out


def parse_every(text):
    try: lo, hi = (float(x) for x in (text.split("-") if "-" in text else (text, text)))
    except ValueError: raise ValueError(f"'{text}' is not a number of seconds or a range such as 10-30")
    if not 1 <= lo <= hi <= 86400: raise ValueError("--every must be between 1 and 86400 seconds, smallest first")
    return [lo, hi]


def ask(question, parse, default):
    while True:
        try: return parse(input(f"{question} [{default}]: ").strip() or default)
        except ValueError as e: print(f"  {e}")


def main(argv):
    from simulator.scenarios import SCENARIOS
    ap = argparse.ArgumentParser(prog="soc demo", description="Generate random simulated alerts in a separate demo dashboard.")
    ap.add_argument("--types", help="comma-separated alert types, or 'all'")
    ap.add_argument("--every", help="seconds between incidents, e.g. 20 or 10-30 (default 10-30)")
    ap.add_argument("--count", type=int, help="stop after this many incidents (default 0 = keep going)")
    ap.add_argument("--seed", type=int, help="repeat the same choice of incidents")
    ap.add_argument("--no-open", action="store_true", help="do not open the browser")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--list", action="store_true", help="show the alert types")
    g.add_argument("--status", action="store_true", help="is the demo running?")
    g.add_argument("--stop", action="store_true", help="stop the demo")
    g.add_argument("--reset", action="store_true", help="stop the demo and delete its simulated data")
    a = ap.parse_args(argv)
    s = soc.Server(demo=True)

    def show():
        for i, (k, (title, _)) in enumerate(SCENARIOS.items(), 1): print(f"  {i:2}. {k:<12} {title}")
    if a.list: show(); return 0
    if a.status: print(f"demo running: {s.url}" if s.process() else "demo stopped"); return 0
    if a.stop: s.stop(); return 0
    if a.reset:
        s.stop(); shutil.rmtree(s.data, ignore_errors=True)
        print("Demo data deleted." if not os.path.exists(s.data) else f"Could not delete all of {s.data}"); return 0
    try:
        if a.count is not None and a.count < 0: raise ValueError("--count cannot be negative")
        types = parse_types(a.types, SCENARIOS) if a.types is not None else None
        every = parse_every(a.every) if a.every else None
    except ValueError as e: ap.error(str(e))
    if types is None and sys.stdin.isatty():
        print("Which alerts should the demo generate?"); show()
        try:
            types = ask("Numbers or names, comma-separated, or 'all'", lambda t: parse_types(t, SCENARIOS), "all")
            if every is None: every = ask("Seconds between alerts (one number or a range)", parse_every, "10-30")
        except (EOFError, KeyboardInterrupt): print("\nCancelled."); return 1
    opts = {"types": types or list(SCENARIOS), "every": every or [10, 30], "count": a.count or 0, "seed": a.seed, "id": uuid.uuid4().hex}
    os.makedirs(s.data, mode=0o700, exist_ok=True)
    path = os.path.join(s.data, "demo.json")
    with open(path + ".tmp", "w", encoding="utf-8") as f: json.dump(opts, f, indent=2)
    os.replace(path + ".tmp", path)                    # a running demo picks this up within a few seconds
    if not s.start(): return 1
    print(f"Generating: {', '.join(opts['types'])}. Stop with: {soc.CMD} demo --stop")
    if not a.no_open: s.open()
    return 0


if __name__ == "__main__": sys.exit(soc.main(["demo", *sys.argv[1:]]))
