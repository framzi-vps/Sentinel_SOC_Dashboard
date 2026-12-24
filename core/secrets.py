"""Encryption of secrets at rest (API keys): AES-256-GCM.
The 256-bit master key lives in the user's login keyring (Secret Service / GNOME Keyring, unlocked at login).
If no keyring is reachable on first use, it falls back to data/.master.key (mode 0600). The chosen store is
remembered in data/.keystore so a temporarily locked keyring never causes a silent new key."""
import base64, logging, os, threading
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from . import config
log = logging.getLogger("secrets")
SERVICE, USER = "sentinel-soc", "master-key"
PREFIX = "enc:v1:"
_lock = threading.Lock(); _key = None
_STORE_FILE = os.path.join(config.DATA, ".keystore")
_KEY_FILE = os.path.join(config.DATA, ".master.key")

def _write_private(path, data: bytes):
    os.makedirs(config.DATA, mode=0o700, exist_ok=True)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f: f.write(data)
    os.replace(path + ".tmp", path); os.chmod(path, 0o600)

def _keyring():
    try:
        import keyring
        return keyring
    except Exception: return None

def _load_key():
    if config.DEMO: raise RuntimeError("API keys are disabled in demo mode")
    store = open(_STORE_FILE).read().strip() if os.path.exists(_STORE_FILE) else None
    kr = _keyring()
    if store in (None, "keyring") and kr:
        try:
            v = kr.get_password(SERVICE, USER)
            if v: return base64.b64decode(v), "keyring"
            if store is None:
                k = AESGCM.generate_key(256); kr.set_password(SERVICE, USER, base64.b64encode(k).decode())
                if base64.b64decode(kr.get_password(SERVICE, USER)) == k:
                    _write_private(_STORE_FILE, b"keyring"); return k, "keyring"
        except Exception as e:
            log.warning("keyring unavailable: %s", e)
        if store == "keyring":
            raise RuntimeError("master key is in the login keyring but the keyring is locked/unavailable")
    if store == "file" and os.path.exists(_KEY_FILE):          # only if the user explicitly chose a file key earlier
        return open(_KEY_FILE, "rb").read(), "file"
    raise RuntimeError("login keyring unavailable - API keys cannot be saved encrypted (unlock your keyring and retry)")

def _get_key():
    global _key
    with _lock:
        if _key is None: _key = _load_key()
        return _key[0]

def store():
    try: _get_key(); return _key[1]
    except Exception as e: return f"unavailable ({e})"

def is_encrypted(v): return isinstance(v, str) and v.startswith(PREFIX)

def encrypt(plaintext: str, aad: str) -> str:
    if not plaintext: return ""
    n = os.urandom(12); ct = AESGCM(_get_key()).encrypt(n, plaintext.encode(), aad.encode())
    return PREFIX + base64.b64encode(n + ct).decode()

def decrypt(token: str, aad: str) -> str:
    if not token: return ""
    if not is_encrypted(token): return token          # legacy plaintext (migrated on next save)
    raw = base64.b64decode(token[len(PREFIX):])
    return AESGCM(_get_key()).decrypt(raw[:12], raw[12:], aad.encode()).decode()
