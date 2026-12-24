"""Module registry + health.
Every feature module (collectors.*, detectors.*, intel.*, phishing.*) MAY define:
  bp     : flask.Blueprint  -> registered at url_prefix='/api/<bp.name>'
  start(): starts background daemon threads (must return quickly, must never raise fatally)
  status(): -> dict {'ok': bool, 'detail': str, ...} shown on the Health panel
Use health.set(name, ok, detail) from threads to report liveness."""
import importlib, logging, threading, time
from . import config
log = logging.getLogger("registry")
MODULES = [
    "intel.reputation", "detectors.botfilter", "detectors.rules",
    "collectors.connections", "collectors.sniffer", "collectors.logins", "collectors.persistence",
    "phishing.analyzer", "phishing.mailbox",
]
DEMO_START = {"intel.reputation", "detectors.botfilter", "detectors.rules", "simulator.engine"}   # nothing that reads this computer
if config.DEMO: MODULES.append("simulator.engine")
loaded = {}
_health = {}; _hl = threading.Lock()
class health:
    @staticmethod
    def set(name, ok, detail=""):
        with _hl: _health[name] = {"ok": bool(ok), "detail": detail, "ts": time.time()}
    @staticmethod
    def all():
        with _hl: return dict(_health)
def load(app):
    for name in MODULES:
        try:
            m = importlib.import_module(name); loaded[name] = m
            if hasattr(m, "bp"): app.register_blueprint(m.bp, url_prefix=f"/api/{m.bp.name}")
        except Exception as e:
            log.exception("load %s failed", name); health.set(name, False, f"load failed: {e}")
def start_all():
    for name, m in loaded.items():
        if config.DEMO and name not in DEMO_START: continue
        if hasattr(m, "start"):
            try: m.start()
            except Exception as e: log.exception("start %s", name); health.set(name, False, f"start failed: {e}")
def statuses():
    out = {}
    for name, m in loaded.items():
        s = {"ok": True, "detail": "off in demo mode"} if config.DEMO and name not in DEMO_START else None
        if s is None and hasattr(m, "status"):
            try: s = m.status()
            except Exception as e: s = {"ok": False, "detail": str(e)}
        out[name] = s or _health.get(name) or {"ok": True, "detail": "loaded"}
    for k, v in health.all().items(): out.setdefault(k, v)
    return out
