"""In-process pub/sub. Detectors subscribe to every stored event.
subscribe(fn) -> fn(event_dict) is called synchronously in the publisher's thread; keep it fast, never raise."""
import logging, threading
_subs = []; _lock = threading.Lock()
log = logging.getLogger("bus")
def subscribe(fn):
    with _lock: _subs.append(fn)
def publish(event):
    for fn in list(_subs):
        try: fn(event)
        except Exception: log.exception("subscriber %s failed", getattr(fn, "__name__", fn))
