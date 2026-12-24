"""Login / session collector (W3).  Events: source='auth'.

Tails /var/log/auth.log (rotation + truncation aware; first run backfills last 24h, incl. auth.log.1),
falling back to `journalctl -f -o json` (auth/authpriv facilities + auth daemons) if the file is unreadable.
Persists its cursor in kv('logins','cursor') so restarts never re-insert lines.
Also polls current sessions (psutil.users() + loginctl) every 15s; metric `logins.sessions` (count) every 60s.

Event kinds: ssh_success, ssh_failed, sudo, sudo_failed, su, login_success, login_failed,
             session_open, session_close, user_added (data.action: user_added|group_added|group_member_added|
             user_deleted|group_deleted|user_modified|password_changed).
Common fields: ts (from the log line), user, src_ip/src_port (remote only), severity, is_noise, summary,
  data: {service, raw, host, pid, ...}. Secondary duplicate lines of one attempt carry data.dup=true
  (e.g. pam_unix(sshd:auth) failure after "Failed password") and are excluded from failure counts.
Kind-specific data: sudo -> command, tty, cwd, target_user ; sudo_failed -> reason, attempts?, tty ;
  su -> target_user, success, tty ; session_* -> session_type (cron|systemd-user|sudo|lightdm|...), by_user ;
  ssh_* -> method (password|publickey|...), invalid_user (bool), reason, injection_suspect (username contains
  spaces/" from "/port text: possible log injection; severity raised to >=2).

HTTP endpoints (blueprint "logins", mounted at /api/logins). `since` = epoch, or < 1e9 means "seconds ago":
  GET /api/logins/sessions
      -> {ts, sessions:[{user, terminal, host, started, pid, remote(bool)}],
          loginctl:[{session, uid, user, seat, tty, state, idle, since}], count}
  GET /api/logins/recent?limit=200&kind=<k[,k2]>&since=<epoch>&noise=1&user=&ip=
      -> {events:[event...]}   (source='auth', newest first; noise hidden unless noise=1;
         kind also accepts groups: 'failed' (ssh_failed,login_failed,sudo_failed), 'success'
         (ssh_success,login_success), 'privilege' (sudo,sudo_failed,su), 'session', 'account' (user_added))
  GET /api/logins/stats?since=<epoch, default now-24h>
      -> {since, by_kind:{kind:count}, by_kind_raw:{kind:count incl. dup lines}, noise_count, failed_total, success_total,
          failed_by_ip:[{ip,count,last}], failed_by_user:[{user,count,last}],
          timeline:[[hour_ts, success, failed], ...]   (every hour bucket from since..now, zero-filled)}
      All aggregates except by_kind_raw/noise_count use one filter: is_noise=0 AND NOT data.dup, so
      failed_total == sum(by_kind[failed kinds]) == sum(timeline failed) and per-ip/user counts never exceed it.
  GET /api/logins/sudo?limit=100&noise=1
      -> {commands:[{id, ts, user, target_user, command, tty, cwd, service, severity, is_noise}],
          failed:[{id, ts, user, reason, tty, severity, summary}]}
"""
import ipaddress, json, logging, os, re, select, shutil, signal, subprocess, sys, threading, time
from datetime import datetime
from flask import Blueprint, jsonify, request
from core import config, db, registry

log = logging.getLogger("logins")
NAME = "collectors.logins"
SOURCE = "auth"
AUTH_LOG = "/var/log/auth.log"
BACKFILL_SECS = 24 * 3600
POLL_SECS = 2.0
SESSION_POLL = 15.0
bp = Blueprint("logins", __name__)

_state = {"source": None, "lines": 0, "events": 0, "errors": 0, "last_line_ts": None, "started": False,
          "detail": "not started"}
_sessions = {"ts": 0, "sessions": [], "loginctl": []}
_lock = threading.Lock()

# ------------------------------------------------------------------ timestamp / line splitting
_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+(.*)$")
_BSD_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+(.*)$")
_TAG_RE = re.compile(r"^([^\s:\[]+|\([^)]*\))(?:\[(\d+)\])?:\s?(.*)$")

def parse_ts(s, now=None):
    """'2026-12-20T21:15:01.123456-05:00' or 'Dec 20 21:15:01' -> epoch float (None on failure)."""
    try:
        if s[:4].isdigit():
            return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
        m = re.match(r"([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})", s)
        if not m: return None
        now = now or time.time(); year = datetime.fromtimestamp(now).year
        dt = datetime(year, _MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))
        ts = dt.timestamp()
        if ts > now + 86400: ts = dt.replace(year=year - 1).timestamp()   # Dec lines read in January
        return ts
    except Exception:
        return None

def split_line(line, now=None):
    """Syslog line -> (ts, host, ident, pid, message) or None."""
    line = line.rstrip("\r\n")
    m = _ISO_RE.match(line)
    if m:
        ts, host, rest = parse_ts(m.group(1)), m.group(2), m.group(3)
    else:
        m = _BSD_RE.match(line)
        if not m: return None
        ts = parse_ts(f"{m.group(1)} {m.group(2)} {m.group(3)}:{m.group(4)}:{m.group(5)}", now)
        host, rest = m.group(6), m.group(7)
    t = _TAG_RE.match(rest)
    if not t: return None
    return ts, host, t.group(1), (int(t.group(2)) if t.group(2) else None), t.group(3)

# ------------------------------------------------------------------ message parsing
def _is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return not a.is_global
    except Exception:
        return True

def _clean_ip(ip):
    if not ip: return None
    ip = ip.strip()
    if ip.startswith("::ffff:"): ip = ip[7:]
    try: ipaddress.ip_address(ip); return ip
    except Exception: return None

def _kvs(s):
    """'logname= uid=0 tty=ssh rhost=1.2.3.4  user=root' -> dict"""
    return dict(re.findall(r"(\w+)=(\S*)", s))

def _sudo_fields(s):
    """'alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update'"""
    out = {}
    for part in s.split(" ; "):
        if "=" in part:
            k, v = part.split("=", 1); out[k.strip()] = v.strip()
    return out

SESSION_SVC_RE = re.compile(r"^pam_unix\(([^:)]+):session\): session (opened|closed) for user (\S+?)(?:\(uid=\d+\))?"
                            r"(?: by (\S*?)(?:\(uid=(\d+)\))?)?\s*$")
AUTH_FAIL_RE = re.compile(r"^pam_unix\(([^:)]+):auth\): authentication failure;(.*)$")
GRAPHICAL = {"lightdm", "gdm-password", "gdm-autologin", "gdm", "login", "sddm", "xdm", "cinnamon-screensaver",
             "gnome-screensaver", "mate-screensaver", "xscreensaver", "kde"}
NOISE_SESSIONS = {"cron", "systemd-user", "lightdm-greeter", "gdm-launch-environment", "sddm-greeter", "polkit-1",
                  "sudo", "atd", "run0"}
# Known automated privileged commands (audit A3-03/A1-05). The command line is attacker-controlled, so a line is noise
# only if the WHOLE command fullmatches one of these anchored patterns (exact executable path, fixed argument grammar,
# no shell metacharacters), it runs as root, and the invoking user is root or a member of the sudo group.
_AUTOMATED = {
    "sudo": [re.compile(r"/usr/bin/mint-refresh-cache"),
             re.compile(r"/usr/lib/linuxmint/mintUpdate/dpkg_lock_check\.sh"),
             re.compile(r"/usr/lib/linuxmint/mintUpdate/checkAPT\.py")],
    "pkexec": [re.compile(r"/usr/libexec/(?:csd|gsd)-backlight-helper --set-brightness \d{1,7}"
                          r"(?: -b (?:firmware|platform|raw))*")],
}
_SHELL_META = re.compile(r"[;|&`$<>\\\n\r()]")
_admins_cache = {"ts": 0, "users": set()}

def _admin_users():
    if time.time() - _admins_cache["ts"] > 300:
        users = {"root"}
        try:
            import grp
            for g in ("sudo", "admin", "wheel"):
                try: users |= set(grp.getgrnam(g).gr_mem)
                except KeyError: pass
        except Exception:
            pass
        _admins_cache.update(ts=time.time(), users=users)
    return _admins_cache["users"]

def _is_automated(kind, user, target, cmd):
    if not cmd or _SHELL_META.search(cmd) or (target or "root") != "root" or user not in _admin_users():
        return False
    return any(p.fullmatch(cmd) for p in _AUTOMATED.get(kind, ()))

def _sudo_split(rest):
    """Split the part after 'user : ' into ({TTY,PWD,USER,...}, command). COMMAND is always last and may itself
    contain ' ; ' or 'USER=' text, so fields are parsed only from the part before the first ' COMMAND='."""
    i = rest.find("COMMAND=")
    head, cmd = (rest[:i], rest[i + 8:].strip()) if i >= 0 else (rest, "")
    return _sudo_fields(head), cmd

# sshd patterns: greedy username, anchored on the trusted suffix at end of line
_SSH_TAIL = r" from (\S+) port (\d+)(?: ssh\d)?"
_SSH_ACCEPT_RE = re.compile(r"^Accepted (\S+) for (.+)" + _SSH_TAIL + r"(?:: \S+(?: \S+)?)?$")
_SSH_FAILED_RE = re.compile(r"^Failed (\S+) for (invalid user )?(.*)" + _SSH_TAIL + r"\s*$")
_SSH_INVALID_RE = re.compile(r"^Invalid user (.*) from (\S+)(?: port (\d+))?\s*$")
_SSH_MAXAUTH_RE = re.compile(r"^(?:error: )?maximum authentication attempts exceeded for (invalid user )?(.*)"
                             + _SSH_TAIL + r"(?: \[preauth\])?\s*$")
_SSH_CLOSED_RE = re.compile(r"^Connection closed by invalid user (.*) (\S+) port (\d+)(?: \[preauth\])?\s*$")

def _pam_rhost_user(kvpart):
    """pam_unix writes '... rhost=<host>  user=<name>' with user LAST; the name may contain attacker text such as
    ' rhost=1.2.3.4', so take the first rhost= and everything after user= (no last-key-wins dict)."""
    m = re.search(r"\brhost=(\S*)\s+user=(.*)$", kvpart)
    if m: return m.group(1), (m.group(2).strip() or None)
    kv = _kvs(kvpart); return kv.get("rhost"), kv.get("user") or None

def _suspicious_name(u):
    return bool(u) and (re.search(r"\s", u) is not None or " from " in u or "port " in u or len(u) > 64)

def _ssh_ev(kind, sev, user, ip, port, summary, **data):
    """Build an sshd event; usernames that look like injected log text are flagged and raise severity."""
    if _suspicious_name(user):
        data["injection_suspect"] = True; sev = max(sev, 2)
        user = user[:128]
    shown = repr(user)[1:-1] if user else "?"
    return _ev(kind, sev, user, ip, port, summary.replace("{u}", shown)[:300], service="sshd", **data)

def _ev(kind, sev=0, user=None, src_ip=None, src_port=None, summary="", noise=False, **data):
    return {"kind": kind, "severity": sev, "user": user, "src_ip": src_ip, "src_port": src_port,
            "summary": summary, "is_noise": 1 if noise else 0, "data": data}

def parse_message(ident, msg, pid=None):
    """Parse one auth message. Returns an event-dict fragment (kind, severity, user, src_ip, summary, data, is_noise)
    or None if the line isn't login-relevant."""
    svc = ident.strip("()").lower() if ident else ""
    m_ = msg.strip()

    # ---------------- sshd
    if svc.startswith("sshd"):
        # sshd logs the client-chosen username verbatim (spaces allowed), so every pattern is anchored on the
        # trusted suffix sshd appends: a greedy prefix makes the LAST " from <ip> port <n>" win (audit A1-04).
        m = _SSH_ACCEPT_RE.match(m_)
        if m:
            meth, user, ip, port = m.group(1), m.group(2), _clean_ip(m.group(3)), int(m.group(4))
            remote_pub = ip and not _is_private(ip)
            sev = 3 if user == "root" else (2 if remote_pub else 1)
            return _ssh_ev("ssh_success", sev, user, ip, port, f"SSH login accepted ({meth}) for {{u}} from {ip}",
                           method=meth)
        m = _SSH_FAILED_RE.match(m_)
        if m:
            user, ip = m.group(3), _clean_ip(m.group(4))
            return _ssh_ev("ssh_failed", 2 if user == "root" else 1, user, ip, int(m.group(5)),
                           f"SSH failed {m.group(1)} for {'invalid user ' if m.group(2) else ''}{{u}} from {ip}",
                           method=m.group(1), invalid_user=bool(m.group(2)), reason="failed_" + m.group(1))
        m = _SSH_INVALID_RE.match(m_)
        if m:
            ip = _clean_ip(m.group(2))
            return _ssh_ev("ssh_failed", 1, m.group(1) or "(empty)", ip, int(m.group(3)) if m.group(3) else None,
                           f"SSH invalid user '{{u}}' from {ip}", invalid_user=True, reason="invalid_user", dup=True)
        m = _SSH_MAXAUTH_RE.match(m_)
        if m:
            ip = _clean_ip(m.group(3))
            return _ssh_ev("ssh_failed", 2, m.group(2), ip, int(m.group(4)),
                           f"SSH max auth attempts exceeded for {{u}} from {ip}", invalid_user=bool(m.group(1)),
                           reason="max_attempts")
        m = _SSH_CLOSED_RE.match(m_)
        if m:
            ip = _clean_ip(m.group(2))
            return _ssh_ev("ssh_failed", 1, m.group(1) or "(empty)", ip, int(m.group(3)),
                           f"SSH connection closed by invalid user '{{u}}' {ip}", invalid_user=True,
                           reason="closed_invalid_user", dup=True)
        m = AUTH_FAIL_RE.match(m_)
        if m:
            rh, u = _pam_rhost_user(m.group(2))
            return _ssh_ev("ssh_failed", 1, u, _clean_ip(rh), None,
                           f"SSH PAM authentication failure for {{u}} from {_clean_ip(rh)}",
                           reason="pam_auth_failure", dup=True)
        m = re.match(r"^PAM (\d+) more authentication failures?;(.*)$", m_)
        if m:
            rh, u = _pam_rhost_user(m.group(2))
            return _ssh_ev("ssh_failed", 1, u, _clean_ip(rh), None,
                           f"SSH {m.group(1)} more PAM failures for {{u}} from {_clean_ip(rh)}",
                           reason="pam_more_failures", attempts=int(m.group(1)), dup=True)
        # fall through to generic session handling below

    # ---------------- sudo
    if svc == "sudo":
        if " : " in m_ and "COMMAND=" in m_:
            user, rest = m_.split(" : ", 1)
            user = user.strip()
            f, cmd = _sudo_split(rest); first = rest.split(" ; ")[0]   # status token comes before any field
            if first.endswith("incorrect password attempts") or first.endswith("incorrect password attempt") \
                    or first in ("user NOT in sudoers", "a password is required", "command not allowed",
                                 "user NOT authorized on host"):
                sev = 3 if "NOT in sudoers" in rest else 2
                n = re.match(r"(\d+) incorrect", first)
                return _ev("sudo_failed", sev, user, summary=f"sudo failed for {user}: {first}", service="sudo",
                           reason=first, attempts=int(n.group(1)) if n else None, tty=f.get("TTY"),
                           cwd=f.get("PWD"), target_user=f.get("USER"), command=cmd)
            f, cmd = _sudo_split(rest)
            noise = (not f.get("TTY") or f.get("TTY") == "unknown") and _is_automated("sudo", user, f.get("USER"), cmd)
            return _ev("sudo", 1 if not noise else 0, user, summary=f"{user} ran sudo as {f.get('USER','root')}: {cmd}"[:300],
                       noise=noise, service="sudo", command=cmd, tty=f.get("TTY"), cwd=f.get("PWD"),
                       target_user=f.get("USER"))
        m = AUTH_FAIL_RE.match(m_)
        if m:
            kv = _kvs(m.group(2)); u = kv.get("ruser") or kv.get("logname") or kv.get("user")
            return _ev("sudo_failed", 2, u or None, summary=f"sudo authentication failure for {u}", service="sudo",
                       reason="pam_auth_failure", tty=kv.get("tty"), target_user=kv.get("user"), dup=True)

    # ---------------- pkexec ("alice: Executing command [USER=root] [TTY=unknown] [CWD=..] [COMMAND=...]")
    if svc == "pkexec":
        m = re.match(r"^(\S+): Executing command \[USER=([^\]]*)\] \[TTY=([^\]]*)\] \[CWD=([^\]]*)\] \[COMMAND=(.*)\]$", m_)
        if m:
            user, tgt, tty, cwd, cmd = m.groups()
            noise = _is_automated("pkexec", user, tgt, cmd)
            return _ev("sudo", 0 if noise else 1, user, summary=f"{user} ran pkexec as {tgt}: {cmd}"[:300], noise=noise,
                       service="pkexec", command=cmd, tty=tty, cwd=cwd, target_user=tgt)
        m = re.match(r"^(\S+): Error executing command as another user: (.*)$", m_)
        if m:
            return _ev("sudo_failed", 2, m.group(1), summary=f"pkexec failed for {m.group(1)}: {m.group(2)}"[:300],
                       service="pkexec", reason=m.group(2))
        m = AUTH_FAIL_RE.match(m_)
        if m:
            kv = _kvs(m.group(2)); u = kv.get("ruser") or kv.get("logname") or kv.get("user")
            return _ev("sudo_failed", 2, u or None, summary=f"pkexec authentication failure for {u}", service="pkexec",
                       reason="pam_auth_failure", target_user=kv.get("user"))

    # ---------------- su
    if svc == "su":
        m = re.match(r"^(FAILED SU|FAILED su|\+|-)?\s*\(to (\S+)\) (\S+) on (\S+)", m_)
        if m:
            ok = not (m.group(1) or "").upper().startswith("FAILED") and m.group(1) != "-"
            tgt, user, tty = m.group(2), m.group(3), m.group(4)
            sev = (2 if not ok else (2 if tgt == "root" else 1))
            return _ev("su", sev, user, summary=f"su {'to' if ok else 'FAILED to'} {tgt} by {user} on {tty}",
                       service="su", target_user=tgt, success=ok, tty=tty)
        m = AUTH_FAIL_RE.match(m_)
        if m:
            kv = _kvs(m.group(2)); u = kv.get("ruser") or kv.get("logname")
            return _ev("su", 2, u or None, summary=f"su authentication failure for {u} -> {kv.get('user')}",
                       service="su", target_user=kv.get("user"), success=False, tty=kv.get("tty"), reason="pam_auth_failure")

    # ---------------- account management
    if svc in ("useradd", "groupadd", "usermod", "userdel", "groupdel", "groupmod", "passwd", "chpasswd", "chage",
               "adduser", "gpasswd", "chsh", "chfn"):
        m = re.match(r"^new user: name=([^,]+),\s*UID=(\d+)", m_)
        if m:
            return _ev("user_added", 3, m.group(1), summary=f"New user created: {m.group(1)} (uid {m.group(2)})",
                       service=svc, action="user_added", uid=int(m.group(2)))
        m = re.match(r"^new group: name=([^,]+)", m_) or re.match(r"^group added to /etc/group: name=([^,]+)", m_)
        if m:
            return _ev("user_added", 2, None, summary=f"New group created: {m.group(1)}", service=svc,
                       action="group_added", group=m.group(1))
        m = re.match(r"^add '([^']+)' to (?:shadow )?group '([^']+)'", m_) or \
            re.match(r"^user (\S+) added by \S+ to group (\S+)", m_)
        if m:
            priv = m.group(2) in ("sudo", "adm", "wheel", "root", "admin", "lpadmin", "docker", "lxd", "disk")
            return _ev("user_added", 3 if priv else 2, m.group(1), summary=f"User {m.group(1)} added to group {m.group(2)}",
                       service=svc, action="group_member_added", group=m.group(2))
        m = re.match(r"^delete user '([^']+)'", m_)
        if m:
            return _ev("user_added", 3, m.group(1), summary=f"User deleted: {m.group(1)}", service=svc, action="user_deleted")
        m = re.match(r"^(?:removed group|group) '([^']+)' removed", m_)
        if m:
            return _ev("user_added", 2, None, summary=f"Group removed: {m.group(1)}", service=svc,
                       action="group_deleted", group=m.group(1))
        m = re.match(r"^pam_unix\(\S+:chauthtok\): password changed for (\S+)", m_) or \
            re.match(r"^password for '([^']+)' changed", m_)
        if m:
            return _ev("user_added", 3 if m.group(1) == "root" else 2, m.group(1),
                       summary=f"Password changed for {m.group(1)}", service=svc, action="password_changed")
        if svc == "usermod" and m_.startswith("change user"):
            u = re.search(r"'([^']+)'", m_)
            return _ev("user_added", 2, u.group(1) if u else None, summary=f"usermod: {m_}"[:300], service=svc,
                       action="user_modified")
    m = re.match(r"^pam_unix\((\S+):chauthtok\): password changed for (\S+)", m_)
    if m:
        return _ev("user_added", 3 if m.group(2) == "root" else 2, m.group(2), summary=f"Password changed for {m.group(2)}",
                   service=svc, action="password_changed")

    # ---------------- polkit
    if svc in ("polkitd", "polkit-agent-helper-1"):
        m = re.match(r"^Operator of (\S+) FAILED to authenticate to gain authorization for action (\S+) for (\S+) "
                     r"\[(.*?)\] \(owned by unix-user:(\S+)\)", m_)
        if m:
            return _ev("login_failed", 1, m.group(5), summary=f"polkit auth FAILED for {m.group(5)}: {m.group(2)}",
                       service="polkit", action_id=m.group(2), process=m.group(4)[:200])
        m = AUTH_FAIL_RE.match(m_)
        if m:
            kv = _kvs(m.group(2)); u = kv.get("user") or kv.get("ruser")
            return _ev("login_failed", 1, u or None, summary=f"polkit authentication failure for {u}", service="polkit")

    # ---------------- unix_chkpwd (duplicate of the PAM failure that precedes it)
    if svc == "unix_chkpwd":
        m = re.match(r"^password check failed for user \((\S+)\)", m_)
        if m:
            return _ev("login_failed", 1, m.group(1), summary=f"Password check failed for {m.group(1)}",
                       service="unix_chkpwd", dup=True, noise=True)

    # ---------------- generic PAM auth failures (lightdm, gdm, login, screensaver, ...)
    m = AUTH_FAIL_RE.match(m_)
    if m:
        pam_svc = m.group(1); kv = _kvs(m.group(2)); u = kv.get("user") or kv.get("logname") or None
        ip = _clean_ip(kv.get("rhost"))
        sev = 2 if u == "root" else 1
        return _ev("login_failed", sev, u, ip, summary=f"Login failed ({pam_svc}) for {u or '?'}"
                   + (f" from {ip}" if ip else ""), service=pam_svc, tty=kv.get("tty"))
    m = re.match(r"^FAILED LOGIN(?: \(\d+\))? (?:on '?(\S+?)'? )?(?:from '?(\S+?)'? )?FOR '?([^',]+)'?, (.*)$", m_)
    if m:
        ip = _clean_ip(m.group(2))
        return _ev("login_failed", 1, m.group(3), ip, summary=f"Console login FAILED for {m.group(3)}: {m.group(4)}",
                   service="login", tty=m.group(1), reason=m.group(4))
    m = re.match(r"^ROOT LOGIN\s+on '?(\S+?)'?(?: from (\S+))?$", m_)
    if m:
        return _ev("login_success", 3, "root", _clean_ip(m.group(2)), summary=f"ROOT login on {m.group(1)}",
                   service="login", tty=m.group(1))

    # ---------------- PAM sessions
    m = SESSION_SVC_RE.match(m_)
    if m:
        stype, oc, user, by, by_uid = m.group(1), m.group(2), m.group(3), m.group(4) or None, m.group(5)
        noise = stype in NOISE_SESSIONS or user in ("lightdm", "gdm", "sddm")
        if oc == "opened" and stype in GRAPHICAL and not noise:
            sev = 3 if user == "root" else 0
            return _ev("login_success", sev, user, summary=f"Interactive login: {user} via {stype}", service=stype,
                       session_type=stype, by_user=by, tty=None)
        if oc == "opened" and stype == "sshd":
            noise = False
        if oc == "opened" and stype == "su" and not noise:
            return _ev("session_open", 1, user, summary=f"su session opened for {user} by {by}", service="su",
                       session_type=stype, by_user=by)
        kind = "session_open" if oc == "opened" else "session_close"
        sev = 1 if (oc == "opened" and user == "root" and not noise) else 0
        return _ev(kind, sev, user, summary=f"Session {oc} for {user} ({stype})" + (f" by {by}" if by else ""),
                   noise=noise, service=stype, session_type=stype, by_user=by)
    return None

def _botfilter(ev):
    try:
        from detectors import botfilter
        r = botfilter.classify(ev)
        if r and r[0]: return True, r[1]
    except Exception:
        pass
    return False, ""

def handle_line(line, now=None, insert=True, min_ts=None):
    """Parse a raw syslog line; insert into db if relevant. Returns event dict or None."""
    sp = split_line(line, now)
    if not sp: return None
    ts, host, ident, pid, msg = sp
    if min_ts is not None and ts is not None and ts < min_ts: return None
    return _emit(ts, host, ident, pid, msg, line.rstrip("\r\n"), insert)

def _emit(ts, host, ident, pid, msg, raw, insert=True):
    with _lock: _state["lines"] += 1; _state["last_line_ts"] = ts
    ev = parse_message(ident, msg, pid)
    if not ev: return None
    ev["ts"] = ts or time.time()
    ev["process"] = (ident or "").strip("()") or None; ev["pid"] = pid
    ev["data"].update(raw=raw[:2000], host=host, pid=pid)
    ev["data"].setdefault("service", ev["process"])
    ev["direction"] = "in" if ev.get("src_ip") and not _is_private(ev["src_ip"]) else "local"
    if ev.get("src_ip"): ev["dst_port"] = 22 if ev["kind"].startswith("ssh") else None
    if not ev["is_noise"]:
        nz, why = _botfilter(dict(ev, source=SOURCE))
        if nz: ev["is_noise"] = 1; ev["data"]["noise_reason"] = why
    ev["data"] = {k: v for k, v in ev["data"].items() if v is not None}
    if insert:
        kind = ev.pop("kind")
        ev = db.insert_event(SOURCE, kind, **ev)
        with _lock: _state["events"] += 1
    return ev

# ------------------------------------------------------------------ file tailer
def _save_cursor(ino, off, ts):
    db.kv_set("logins", "cursor", {"mode": "file", "inode": ino, "offset": off, "last_ts": ts})

def _read_complete(f, start_off):
    """Read complete lines from binary file f starting at start_off. Returns (lines, new_off)."""
    f.seek(start_off); out = []; off = start_off
    while True:
        chunk = f.read(1 << 20)
        if not chunk: break
        nl = chunk.rfind(b"\n")
        if nl < 0:
            break
        part = chunk[:nl + 1]; off += len(part)
        out.extend(part.decode("utf-8", "replace").splitlines())
        if nl + 1 < len(chunk):
            f.seek(off)
        if len(out) > 20000: break   # bound memory; caller loops for the rest
    return out, off

def _process(lines, min_ts=None):
    last = None
    for ln in lines:
        try:
            handle_line(ln, min_ts=min_ts)
            sp_ts = _state["last_line_ts"]
            if sp_ts: last = sp_ts
        except Exception:
            with _lock: _state["errors"] += 1
            log.exception("line failed: %r", ln[:200])
    return last

def _backfill_rotated(min_ts):
    p = AUTH_LOG + ".1"
    try:
        if os.path.exists(p) and os.path.getmtime(p) >= min_ts:
            with open(p, "rb") as f:
                lines, _ = _read_complete(f, 0)
            _process(lines, min_ts=min_ts)
    except Exception:
        log.exception("backfill rotated")

def _file_loop(stop=None):
    cur = db.kv_get("logins", "cursor") or {}
    f = open(AUTH_LOG, "rb"); st = os.fstat(f.fileno())
    ino, off = st.st_ino, 0
    last_ts = cur.get("last_ts")
    min_ts = None
    if cur.get("mode") == "file" and cur.get("inode") == ino and cur.get("offset", 0) <= st.st_size:
        off = cur["offset"]                                 # clean resume
    elif cur.get("mode") == "file" and cur.get("inode"):
        # rotated (or truncated) while we were down: drain the old file if it's now auth.log.1, then new from 0
        try:
            p1 = AUTH_LOG + ".1"
            if os.path.exists(p1) and os.stat(p1).st_ino == cur["inode"]:
                with open(p1, "rb") as f1:
                    lines, _ = _read_complete(f1, cur.get("offset", 0))
                _process(lines)
                min_ts = None
            else:
                min_ts = last_ts
        except Exception:
            min_ts = last_ts
        if min_ts is None and cur.get("inode") == ino: min_ts = last_ts   # truncated in place
    else:
        min_ts = time.time() - BACKFILL_SECS                # first run: backfill 24h
        if cur.get("last_ts"): min_ts = max(min_ts, cur["last_ts"])
        _backfill_rotated(min_ts)
    with _lock: _state["source"] = AUTH_LOG; _state["detail"] = f"tailing {AUTH_LOG}"
    saved_off = None
    while not (stop and stop.is_set()):
        try:
            lines, off = _read_complete(f, off)
            if lines:
                t = _process(lines, min_ts=min_ts)   # min_ts is in the past: only filters the catch-up portion
                if t: last_ts = t
            if off != saved_off:
                _save_cursor(ino, off, last_ts); saved_off = off
            if len(lines) > 20000: continue           # more backlog: keep reading without sleeping
            try: st2 = os.stat(AUTH_LOG)
            except FileNotFoundError: st2 = None
            if st2 is not None and st2.st_ino != ino:  # rotated: drain old file, then follow the new one
                lines, off = _read_complete(f, off)
                if lines:
                    t = _process(lines)
                    if t: last_ts = t
                f.close(); f = open(AUTH_LOG, "rb"); ino = os.fstat(f.fileno()).st_ino; off = 0; min_ts = None
                log.info("auth.log rotated; following new inode %s", ino)
                _save_cursor(ino, 0, last_ts); saved_off = 0
                continue
            if st2 is not None and st2.st_size < off:   # truncated in place
                log.info("auth.log truncated; restarting at 0"); off = 0; min_ts = last_ts
                continue
            registry.health.set(NAME, True, f"tailing {AUTH_LOG}: {_state['events']} events")
        except Exception as e:
            with _lock: _state["errors"] += 1
            log.exception("file loop"); registry.health.set(NAME, False, f"file loop error: {e}")
            time.sleep(5)
        if stop is not None:
            if stop.wait(POLL_SECS): break
        else:
            time.sleep(POLL_SECS)
    f.close()

# ------------------------------------------------------------------ journald fallback
JOURNAL_COMMS = ["sshd", "sudo", "su", "login", "gdm-password", "lightdm", "systemd-logind", "polkitd", "pkexec",
                 "useradd", "usermod", "userdel", "groupadd", "passwd", "chpasswd", "unix_chkpwd",
                 "cinnamon-screensaver-pam-helper"]

def _pdeathsig():
    try:
        import ctypes
        ctypes.CDLL("libc.so.6").prctl(1, signal.SIGTERM)   # PR_SET_PDEATHSIG
    except Exception:
        pass

def _journal_loop(stop=None):
    cur = db.kv_get("logins", "cursor") or {}
    args = ["journalctl", "-f", "-o", "json", "--no-pager", "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]
    for c in JOURNAL_COMMS: args += ["+", f"_COMM={c[:15]}"]
    if cur.get("mode") == "journal" and cur.get("cursor"):
        args.insert(1, f"--after-cursor={cur['cursor']}")
    else:
        args.insert(1, "--since=-24h")
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, preexec_fn=_pdeathsig)
    with _lock: _state["source"] = "journald"; _state["detail"] = "following journalctl"
    last_save = 0; jcur = None; buf = b""; fd = p.stdout.fileno()
    try:
        while not (stop and stop.is_set()):
            r, _, _ = select.select([fd], [], [], POLL_SECS)
            if not r:
                if p.poll() is not None: raise RuntimeError(f"journalctl exited {p.returncode}")
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                p.wait(5); raise RuntimeError(f"journalctl exited {p.returncode}")
            buf += chunk
            *lines, buf = buf.split(b"\n")
            if len(buf) > 1 << 20: buf = b""          # absurd line: drop
            for ln in lines:
                if ln.strip(): jcur = _journal_entry(ln) or jcur
            if jcur and time.time() - last_save > 2:
                db.kv_set("logins", "cursor", {"mode": "journal", "cursor": jcur, "last_ts": _state["last_line_ts"]})
                last_save = time.time()
            registry.health.set(NAME, True, f"journald: {_state['events']} events")
    finally:
        if jcur: db.kv_set("logins", "cursor", {"mode": "journal", "cursor": jcur, "last_ts": _state["last_line_ts"]})
        try: p.terminate(); p.wait(3)
        except Exception: pass

def _journal_entry(ln):
    """Process one journalctl JSON line; returns its __CURSOR."""
    try:
        j = json.loads(ln)
        msg = j.get("MESSAGE")
        if isinstance(msg, list): msg = bytes(msg).decode("utf-8", "replace")
        ts = int(j.get("__REALTIME_TIMESTAMP", 0)) / 1e6 or None
        ident = j.get("SYSLOG_IDENTIFIER") or j.get("_COMM") or ""
        pid = j.get("SYSLOG_PID") or j.get("_PID")
        pid = int(pid) if pid and str(pid).isdigit() else None
        host = j.get("_HOSTNAME")
        raw = f"{datetime.fromtimestamp(ts).isoformat() if ts else ''} {host} {ident}[{pid}]: {msg}"
        _emit(ts, host, ident, pid, msg or "", raw)
        return j.get("__CURSOR")
    except Exception:
        with _lock: _state["errors"] += 1
        return None

def _tail_main():
    if not os.path.exists(AUTH_LOG) and not shutil.which("journalctl"):
        msg = f"login monitoring needs auth.log or journald (Linux); not available on {sys.platform}"
        with _lock: _state["detail"] = msg
        registry.health.set(NAME, False, msg); log.warning(msg)
        return
    while True:
        try:
            if os.access(AUTH_LOG, os.R_OK):
                _file_loop()
            else:
                _journal_loop()
        except Exception as e:
            log.exception("logins collector crashed; restarting in 10s")
            with _lock: _state["errors"] += 1; _state["detail"] = f"error: {e}"
            registry.health.set(NAME, False, f"error: {e}")
        time.sleep(10)

# ------------------------------------------------------------------ live sessions
def poll_sessions():
    if config.DEMO: return [], []                  # never show this computer's real sessions in the demo
    out = []
    try:
        import psutil
        for u in psutil.users():
            host = u.host or ""
            ip = _clean_ip(host)
            out.append({"user": u.name, "terminal": u.terminal, "host": host, "started": u.started, "pid": u.pid,
                        "remote": bool(ip and not ipaddress.ip_address(ip).is_loopback)})
    except Exception:
        pass
    lc = []
    try:
        r = subprocess.run(["loginctl", "list-sessions", "-o", "json"], capture_output=True, text=True, timeout=5)
        if r.returncode == 0 and r.stdout.strip().startswith("["):
            lc = json.loads(r.stdout)
        else:
            r = subprocess.run(["loginctl", "list-sessions", "--no-legend"], capture_output=True, text=True, timeout=5)
            for ln in r.stdout.splitlines():
                p = ln.split()
                if len(p) >= 3:
                    lc.append({"session": p[0], "uid": int(p[1]) if p[1].isdigit() else p[1], "user": p[2],
                               "seat": p[3] if len(p) > 3 else None, "tty": p[4] if len(p) > 4 else None,
                               "state": p[5] if len(p) > 5 else None})
    except Exception:
        pass
    with _lock:
        _sessions.update(ts=time.time(), sessions=out, loginctl=lc)
    return out, lc

def _session_main():
    last_metric = 0
    while True:
        try:
            s, lc = poll_sessions()
            if time.time() - last_metric >= 60:
                db.record_metric("logins.sessions", max(len(s), len(lc))); last_metric = time.time()
        except Exception:
            log.exception("session poll")
        time.sleep(SESSION_POLL)

# ------------------------------------------------------------------ module protocol
def start():
    if _state["started"]: return
    _state["started"] = True
    threading.Thread(target=_tail_main, name="logins-tail", daemon=True).start()
    threading.Thread(target=_session_main, name="logins-sessions", daemon=True).start()

def status():
    with _lock:
        s = dict(_state)
    ok = s["started"] and s["source"] is not None
    return {"ok": bool(ok), "detail": f"{s['detail']}; {s['events']} events from {s['lines']} lines"
            + (f"; {s['errors']} errors" if s["errors"] else ""), "source": s["source"], "events": s["events"],
            "lines": s["lines"], "errors": s["errors"], "last_line_ts": s["last_line_ts"],
            "sessions": len(_sessions["sessions"])}

# ------------------------------------------------------------------ HTTP
KIND_GROUPS = {"failed": ["ssh_failed", "login_failed", "sudo_failed"], "success": ["ssh_success", "login_success"],
               "privilege": ["sudo", "sudo_failed", "su"], "session": ["session_open", "session_close"],
               "account": ["user_added"]}
FAILED = KIND_GROUPS["failed"]; SUCCESS = KIND_GROUPS["success"]

def _f(v, d=None):
    try: return float(v)
    except (TypeError, ValueError): return d

def _since(v):
    """epoch, or a value < 1e9 meaning "seconds ago" (same convention as /api/traffic, /api/dns)."""
    v = _f(v)
    if v is None or v <= 0: return None
    return time.time() - v if v < 1e9 else v

def _i(v, d, hi=5000):
    try: return max(1, min(int(v), hi))
    except (TypeError, ValueError): return d

@bp.get("/sessions")
def api_sessions():
    with _lock: s = dict(_sessions)
    if time.time() - s["ts"] > SESSION_POLL * 2:
        poll_sessions()
        with _lock: s = dict(_sessions)
    return jsonify(ts=s["ts"], sessions=s["sessions"], loginctl=s["loginctl"],
                   count=max(len(s["sessions"]), len(s["loginctl"])))

@bp.get("/recent")
def api_recent():
    a = request.args
    q, args = "SELECT * FROM events WHERE source=?", [SOURCE]
    kinds = []
    for k in (a.get("kind") or "").split(","):
        k = k.strip()
        if k: kinds += KIND_GROUPS.get(k, [k])
    if kinds: q += f" AND kind IN({','.join('?'*len(kinds))})"; args += kinds
    if a.get("noise") != "1": q += " AND is_noise=0"
    since = _since(a.get("since"))
    if since: q += " AND ts>=?"; args.append(since)
    if a.get("user"): q += " AND user=?"; args.append(a.get("user"))
    if a.get("ip"): q += " AND src_ip=?"; args.append(a.get("ip"))
    q += " ORDER BY ts DESC, id DESC LIMIT ?"; args.append(_i(a.get("limit"), 200))
    return jsonify(events=[db._row(r) for r in db.conn().execute(q, args)])

def stats(since=None):
    now = time.time(); since = since or now - 86400
    since = max(since, now - 90 * 86400)          # bound the zero-filled hourly timeline (<= ~2160 buckets)
    c = db.conn()
    # ONE filter definition for every aggregate (audit A2-13): not noise, not a duplicate line of the same attempt.
    base = "source=? AND ts>=? AND is_noise=0 AND COALESCE(json_extract(data,'$.dup'),0)=0"
    ba = [SOURCE, since]
    by_kind = {r[0]: r[1] for r in c.execute(f"SELECT kind, COUNT(*) FROM events WHERE {base} GROUP BY kind", ba)}
    by_kind_raw = {r[0]: r[1] for r in c.execute(
        "SELECT kind, COUNT(*) FROM events WHERE source=? AND ts>=? AND is_noise=0 GROUP BY kind", ba)}
    noise = c.execute("SELECT COUNT(*) FROM events WHERE source=? AND ts>=? AND is_noise=1", ba).fetchone()[0]
    ph = ",".join("?" * len(FAILED))
    fip = [{"ip": r[0], "count": r[1], "last": r[2]} for r in c.execute(
        f"SELECT src_ip, COUNT(*), MAX(ts) FROM events WHERE {base} AND kind IN({ph}) AND src_ip IS NOT NULL "
        f"GROUP BY src_ip ORDER BY 2 DESC LIMIT 25", ba + FAILED)]
    fuser = [{"user": r[0], "count": r[1], "last": r[2]} for r in c.execute(
        f"SELECT user, COUNT(*), MAX(ts) FROM events WHERE {base} AND kind IN({ph}) AND user IS NOT NULL "
        f"GROUP BY user ORDER BY 2 DESC LIMIT 25", ba + FAILED)]
    buckets = {}
    start_h = int(since // 3600 * 3600)
    for h in range(start_h, int(now) + 1, 3600): buckets[h] = [h, 0, 0]
    for r in c.execute(f"SELECT CAST(ts/3600 AS INTEGER)*3600 h, kind, COUNT(*) FROM events WHERE {base} "
                       f"AND kind IN({','.join('?'*(len(FAILED)+len(SUCCESS)))}) GROUP BY h, kind", ba + FAILED + SUCCESS):
        b = buckets.setdefault(r[0], [r[0], 0, 0])
        b[1 if r[1] in SUCCESS else 2] += r[2]
    tl = [buckets[k] for k in sorted(buckets)]
    return {"since": since, "by_kind": by_kind, "by_kind_raw": by_kind_raw, "noise_count": noise,
            "failed_total": sum(by_kind.get(k, 0) for k in FAILED), "success_total": sum(by_kind.get(k, 0) for k in SUCCESS),
            "failed_by_ip": fip, "failed_by_user": fuser, "timeline": tl}

@bp.get("/stats")
def api_stats():
    return jsonify(stats(_since(request.args.get("since"))))

@bp.get("/sudo")
def api_sudo():
    a = request.args; lim = _i(a.get("limit"), 100, 1000)
    nz = "" if a.get("noise") == "1" else " AND is_noise=0"
    c = db.conn(); cmds, failed = [], []
    for r in c.execute(f"SELECT * FROM events WHERE source=? AND kind='sudo'{nz} ORDER BY ts DESC LIMIT ?", (SOURCE, lim)):
        e = db._row(r); d = e.get("data") or {}
        cmds.append({"id": e["id"], "ts": e["ts"], "user": e["user"], "target_user": d.get("target_user"),
                     "command": d.get("command"), "tty": d.get("tty"), "cwd": d.get("cwd"), "service": d.get("service"),
                     "severity": e["severity"], "is_noise": e["is_noise"]})
    for r in c.execute("SELECT * FROM events WHERE source=? AND kind='sudo_failed' ORDER BY ts DESC LIMIT ?", (SOURCE, lim)):
        e = db._row(r); d = e.get("data") or {}
        failed.append({"id": e["id"], "ts": e["ts"], "user": e["user"], "reason": d.get("reason"), "tty": d.get("tty"),
                       "severity": e["severity"], "summary": e["summary"]})
    return jsonify(commands=cmds, failed=failed)
