#!/bin/bash
# SENTINEL — grant (or revoke) raw packet-capture capability for the DNS/SYN sniffer.
#   sudo ./setup_capture.sh            install a root-owned copy of the system python with cap_net_raw only
#   sudo ./setup_capture.sh --undo     remove it (and clean up capabilities left by older versions of this script)
#   ./setup_capture.sh --status        show current state (no sudo needed)
#   ./setup_capture.sh --dry-run [--undo]   print what would be done, change nothing (no sudo needed)
#   sudo ./setup_capture.sh --yes      no confirmation prompt
#
# Security design (this runs as root, so every path the normal user can write is treated as hostile):
#   * Nothing under the project directory / .venv is executed, sourced, installed or setcap'd as root.
#     The project's .venv/pyvenv.cfg is read only as data (to compare the python version), never to pick a path.
#   * The source interpreter is /usr/bin/python3.X (resolved from root-owned /usr/bin/python3); every path component
#     must be root-owned, not group/other-writable, and not a symlink.
#   * The copy lives in a root-owned directory: /usr/local/lib/sentinel/python3-capture (dir 0755 root:root,
#     file 0750 root:<invoking user's primary group>), so it cannot be swapped or modified by the user.
#     It is written to a temp name in that directory, setcap'd there, then renamed into place (atomic).
#   * Only cap_net_raw (=ep) is granted. The venv's interpreter is NOT touched: pip, tests and other scripts run
#     without any capability. Only `soc` launches app.py with the capture interpreter:
#         PYTHONPATH=<project>/.venv/lib/python3.X/site-packages  /usr/local/lib/sentinel/python3-capture -s app.py
#   * Residual risk (documented): any process running as the invoking user can execute the copy and sniff traffic
#     (that is the capability SENTINEL itself needs as that user). Revoke with --undo.
#   After a system Python update, re-run this script (--status reports a stale copy).
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022
unset IFS
# don't let an inherited environment influence anything we run as root
for v in $(compgen -e); do case "$v" in PATH|HOME|TERM|SUDO_USER|SUDO_UID|SUDO_GID|LANG|LC_ALL) ;; *) unset "$v" 2>/dev/null || true;; esac; done

SELF_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
DEST_DIR=/usr/local/lib/sentinel
DEST="$DEST_DIR/python3-capture"
CAPS="cap_net_raw=ep"
DRY=0; MODE=install; YES=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1;; --undo) MODE=undo;; --status) MODE=status;; --yes) YES=1;;
    *) echo "usage: sudo $0 [--undo|--status|--dry-run|--yes]" >&2; exit 2;;
  esac
done

die(){ echo "error: $*" >&2; exit 1; }
run(){ if [ "$DRY" = 1 ]; then echo "[dry-run] $*"; else "$@"; fi; }

# a path is trusted if it and every parent directory are real (non-symlink) root-owned, not group/other-writable
trusted_path(){
  local p="$1" cur=""
  [ -n "$p" ] && [ "${p#/}" != "$p" ] || return 1
  IFS=/ read -r -a parts <<<"${p#/}"
  [ "$(stat -c '%u' /)" = 0 ] || return 1
  for c in "${parts[@]}"; do
    [ -n "$c" ] || continue
    cur="$cur/$c"
    [ -e "$cur" ] || return 0              # not created yet: parents already checked
    [ ! -L "$cur" ] || { echo "  untrusted: $cur is a symlink" >&2; return 1; }
    [ "$(stat -c '%u' "$cur")" = 0 ] || { echo "  untrusted: $cur not owned by root" >&2; return 1; }
    local m; m=$(stat -c '%a' "$cur")
    (( (8#$m & 8#022) == 0 )) || { echo "  untrusted: $cur is group/other-writable ($m)" >&2; return 1; }
  done
}

# ---- system interpreter (from root-owned /usr/bin only)
SYS_PY="$(readlink -f /usr/bin/python3 || true)"
case "$SYS_PY" in /usr/bin/python3.[0-9]*) ;; *) die "unexpected system python: '$SYS_PY'";; esac
[ -f "$SYS_PY" ] && [ -x "$SYS_PY" ] || die "system python not executable: $SYS_PY"
PYVER="${SYS_PY##*/python}"                      # e.g. 3.12
trusted_path "$SYS_PY" || die "system python path is not trusted: $SYS_PY"

# venv version (data only) — the copy must match the venv's site-packages ABI
VENV_VER="$(sed -n 's/^version *= *\([0-9]*\.[0-9]*\).*/\1/p' "$SELF_DIR/.venv/pyvenv.cfg" 2>/dev/null | head -1 || true)"
SITE="$SELF_DIR/.venv/lib/python$PYVER/site-packages"

INV_USER="${SUDO_USER:-$(id -un)}"
INV_GROUP="$(id -gn "$INV_USER" 2>/dev/null || true)"

status(){
  local sc; sc="$(getcap "$SYS_PY" 2>/dev/null || true)"
  echo "system python:  $SYS_PY${sc:+   WARNING: has caps ($sc) — run sudo $0 --undo}"
  echo "venv version:   ${VENV_VER:-unknown}${VENV_VER:+$([ "$VENV_VER" = "$PYVER" ] || echo "   WARNING: differs from system $PYVER")}"
  if [ -e "$DEST" ]; then
    echo "capture binary: $DEST  ($(stat -c '%U:%G %a' "$DEST"))  caps: $(getcap "$DEST" 2>/dev/null | sed 's/^[^ ]* //' || true)"
    cmp -s "$DEST" "$SYS_PY" || echo "  STALE: system python was updated — re-run: sudo $0"
    trusted_path "$DEST" >/dev/null 2>&1 || echo "  WARNING: $DEST path is not root-owned/trusted — run sudo $0 --undo"
  else
    echo "capture binary: <none> (sniffer runs unprivileged)"
  fi
  local leg="$SELF_DIR/.venv/bin/python3-capture"
  [ -e "$leg" ] || [ "$(readlink "$SELF_DIR/.venv/bin/python3" 2>/dev/null)" = python3-capture ] && \
    echo "legacy:         old venv capture copy present — run sudo $0 --undo"
  echo "launch with:    PYTHONPATH=$SITE $DEST -s app.py   (done by ./soc when the binary exists)"
}

legacy_cleanup(){
  # older versions of this script: caps on the system python, or a capped copy inside the user's venv.
  local sc; sc="$(getcap "$SYS_PY" 2>/dev/null || true)"
  if echo "$sc" | grep -q cap_net; then run setcap -r "$SYS_PY"; echo "removed capabilities from $SYS_PY"; fi
  local bin="$SELF_DIR/.venv/bin"
  if [ -e "$bin/python3-capture" ] || [ "$(readlink "$bin/python3" 2>/dev/null)" = python3-capture ]; then
    # user-owned paths: act as the user, never as root
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
      run setpriv --reuid="$SUDO_USER" --regid="$INV_GROUP" --init-groups --inh-caps=-all \
        /bin/sh -c 'ln -sfn /usr/bin/python3 "$1/python3" && rm -f "$1/python3-capture"' sh "$bin"
      echo "restored $bin/python3 -> /usr/bin/python3 and removed the legacy venv copy (as $SUDO_USER)"
    else
      echo "note: legacy $bin/python3-capture present; remove it as the owning user:"
      echo "      ln -sfn /usr/bin/python3 $bin/python3 && rm -f $bin/python3-capture"
    fi
  fi
}

case "$MODE" in
  status) status; exit 0;;
esac

[ "$DRY" = 1 ] || [ "$(id -u)" -eq 0 ] || die "run with sudo: sudo $0 ${MODE/install/}"
command -v setcap >/dev/null || die "setcap missing (sudo apt install libcap2-bin)"
[ "$(command -v setcap)" = /usr/sbin/setcap ] || [ "$(command -v setcap)" = /sbin/setcap ] || die "unexpected setcap path"

if [ "$MODE" = undo ]; then
  if [ -e "$DEST" ] || [ -L "$DEST" ]; then
    [ ! -L "$DEST_DIR" ] || die "$DEST_DIR is a symlink; refusing (inspect manually)"
    run rm -f -- "$DEST"; echo "removed $DEST"
  fi
  [ -d "$DEST_DIR" ] && [ ! -L "$DEST_DIR" ] && run rmdir --ignore-fail-on-non-empty -- "$DEST_DIR"
  legacy_cleanup
  echo "capture capability removed; SENTINEL's sniffer will run unprivileged after restart (soc restart)"
  exit 0
fi

# ---- install
[ -n "$INV_GROUP" ] || die "cannot determine primary group of $INV_USER"
[ "$INV_USER" != root ] || [ "$DRY" = 1 ] || die "run via sudo from your normal account (SUDO_USER unset)"
if [ -n "$VENV_VER" ] && [ "$VENV_VER" != "$PYVER" ]; then
  die "venv python $VENV_VER != system python $PYVER; recreate the venv first"
fi
trusted_path "$DEST_DIR" || die "$DEST_DIR (or a parent) is not root-owned/trusted"
[ ! -L "$DEST" ] || die "$DEST is a symlink; refusing"

cat <<EOF

  WARNING ──────────────────────────────────────────────────────────────────────
  This copies $SYS_PY to

      $DEST   (root:$INV_GROUP, mode 0750)

  and grants it ONLY cap_net_raw (raw packet capture). The system interpreter and
  the project venv are NOT modified. Processes running as '$INV_USER' (or in group
  '$INV_GROUP') can run that binary and capture packets; that is what SENTINEL needs.
  Revoke at any time with:   sudo $0 --undo
  ──────────────────────────────────────────────────────────────────────────────
EOF

if [ -e "$DEST" ] && cmp -s "$DEST" "$SYS_PY" && [ "$(stat -c '%u %a' "$DEST")" = "0 750" ] \
   && [ "$(getcap "$DEST" | sed 's/^[^ ]* //')" = "cap_net_raw=ep" ]; then
  echo "already granted: $(getcap "$DEST")"; legacy_cleanup; exit 0
fi
if [ "$YES" != 1 ] && [ "$DRY" != 1 ]; then
  read -r -p "Proceed? [y/N] " ans
  [[ "$ans" =~ ^[Yy]$ ]] || { echo "aborted"; exit 1; }
fi

run install -d -o root -g root -m 0755 "$DEST_DIR"
[ "$DRY" = 1 ] || trusted_path "$DEST_DIR" || die "$DEST_DIR not trusted after creation"
TMP="$DEST_DIR/.python3-capture.$$"
run install -o root -g "$INV_GROUP" -m 0750 -T "$SYS_PY" "$TMP"
[ "$DRY" = 1 ] || { [ -f "$TMP" ] && [ ! -L "$TMP" ]; } || die "temp copy missing"
run setcap "$CAPS" "$TMP"
run mv -fT "$TMP" "$DEST"
[ "$DRY" = 1 ] || echo "granted: $(getcap "$DEST")"
legacy_cleanup
echo "Restart SENTINEL (soc restart); the sniffer should report mode=capture at /api/dns/status."
