"""Settings stored in data/config.json. get(key, default) / set(key, value)."""
import json, os, threading
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.environ.get("SENTINEL_DEMO") == "1"     # demo mode: simulated alerts only, own folder and port, no real monitoring
DATA = os.path.join(ROOT, "demo-data" if DEMO else "data")
PATH = os.path.join(DATA, "config.json")
_lock = threading.Lock()
DEFAULTS = {
    "host": "127.0.0.1", "port": 7778 if DEMO else 7777,
    "api_keys": {"abuseipdb": "", "virustotal": "", "urlscan": "", "abusech": ""},
    "online_lookups": False,          # if False never send IPs/domains to 3rd-party reputation APIs
    "thunderbird_profile": "",        # auto-detected if blank
    "config_version": 2,
    "retention_days": 7,
    "mailbox_folders": [],            # [] = Inbox/Junk/Spam; ["*"] = all folders
    "feed_updates": False,            # True = allow blocklist/country-DB downloads (auto every 12h + manual refresh)
    "syn_rdns": False,                # True = PTR-lookup inbound SYN sources (tips off attacker DNS; off for privacy)
}
_cache = {"mtime": None, "data": None}
def _load():
    try: m = os.stat(PATH).st_mtime_ns
    except FileNotFoundError: return json.loads(json.dumps(DEFAULTS))
    if _cache["mtime"] != m:
        with open(PATH) as f: _cache["data"] = {**DEFAULTS, **json.load(f)}
        _cache["mtime"] = m
    return json.loads(json.dumps(_cache["data"]))      # deep copy: callers may mutate
def _aad(name): return "sentinel-api-key:" + name
def _decrypt_keys(enc):
    from . import secrets
    out = {}
    for k, v in (enc or {}).items():
        try: out[k] = secrets.decrypt(v, _aad(k))
        except Exception: out[k] = ""            # undecryptable (keyring locked / tampered): treat as unset
    return out
def get(key, default=None):
    v = _load().get(key, default)
    if key == "api_keys": return _decrypt_keys(v)
    return v
def all():
    """Settings WITHOUT secrets in clear (api_keys values are the encrypted tokens)."""
    return _load()
def set(key, value):
    if key == "api_keys":
        from . import secrets
        value = {k: secrets.encrypt(v, _aad(k)) if v and not secrets.is_encrypted(v) else (v or "")
                 for k, v in value.items()}
    with _lock:
        c = _load(); c[key] = value
        c = {k: v for k, v in c.items() if k not in DEFAULTS or v != DEFAULTS[k] or k in _explicit(k, key)}
        os.makedirs(DATA, mode=0o700, exist_ok=True)
        fd = os.open(PATH + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f: json.dump(c, f, indent=2)
        os.replace(PATH + ".tmp", PATH); os.chmod(PATH, 0o600)
def _explicit(k, key):
    return {key}                       # the key being set is always persisted, even if it equals the default
PRIVACY_KEYS = ("syn_rdns", "feed_updates")   # no UI sets these; values written only because old set() saved all defaults
def migrate():
    """v2: drop privacy keys that were persisted implicitly by the old set() (which saved every default);
    then encrypt any plaintext API keys."""
    if os.path.exists(PATH):
        with open(PATH) as f: raw = json.load(f)
        if raw.get("config_version", 1) < 2:
            for k in PRIVACY_KEYS: raw.pop(k, None)
            raw["config_version"] = 2
            os.makedirs(DATA, mode=0o700, exist_ok=True)
            fd = os.open(PATH + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f: json.dump(raw, f, indent=2)
            os.replace(PATH + ".tmp", PATH); _cache["mtime"] = None
    _migrate_keys()
def _migrate_keys():
    """Encrypt any plaintext API keys left in config.json."""
    raw = _load().get("api_keys", {})
    from . import secrets
    if any(v and not secrets.is_encrypted(v) for v in raw.values()): set("api_keys", raw)
