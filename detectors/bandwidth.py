"""Bandwidth spike detector. The connections collector calls observe() with the current upload/download rate.

Rates are averaged over WINDOW seconds. A window is a spike when its average is at least FACTOR times the median of the
last HISTORY windows AND above a fixed floor, so a quiet computer does not alert on small changes. It needs MIN_HISTORY
windows first. A spike is stored as a `bandwidth_spike` event; detectors/rules.py turns that into the alert."""
import statistics, threading
from collections import deque
from core import db

WINDOW = 60.0
HISTORY, MIN_HISTORY = 60, 10
FACTOR = 8.0
FLOOR = {"upload": 2e6, "download": 10e6}          # bytes/s
COOLDOWN = 1800.0

_lock = threading.Lock()


def reset():
    global _start, _samples, _hist, _last
    _start, _samples = None, []
    _hist = {"upload": deque(maxlen=HISTORY), "download": deque(maxlen=HISTORY)}
    _last = {}


reset()


def observe(sent_bps, recv_bps, ts):
    """Add one sample. Returns the list of events stored (normally empty)."""
    global _start, _samples
    with _lock:
        if _start is None: _start = ts
        _samples.append((float(sent_bps), float(recv_bps)))
        if ts - _start < WINDOW: return []
        window_s, rows = ts - _start, _samples
        _start, _samples = ts, []
        spikes = []
        for i, flow in enumerate(("upload", "download")):
            avg = statistics.fmean(r[i] for r in rows)
            hist = _hist[flow]
            base = statistics.median(hist) if hist else 0.0
            if (len(hist) >= MIN_HISTORY and avg >= FLOOR[flow] and avg >= FACTOR * base
                    and ts - _last.get(flow, float("-inf")) >= COOLDOWN):
                _last[flow] = ts
                spikes.append((flow, avg, base))
            hist.append(avg)
    return [db.insert_event("connections", "bandwidth_spike", ts=ts, severity=0, direction="out" if f == "upload" else "in",
                            summary=f"{f} averaged {avg / 1e6:.1f} MB/s (normal {base / 1e6:.2f} MB/s)",
                            data={"flow": f, "bps": round(avg), "baseline_bps": round(base), "window_s": round(window_s)})
            for f, avg, base in spikes]
