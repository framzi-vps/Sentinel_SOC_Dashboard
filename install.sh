#!/bin/sh
# SENTINEL installer for Linux and macOS. Creates .venv in this folder and installs the pinned packages. No sudo needed.
set -eu
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null 2>&1 || { echo "Python 3.10 or newer is required (see README.md)." >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { echo "Python 3.10 or newer is required; found $("$PY" --version)." >&2; exit 1; }
[ -x .venv/bin/python ] || "$PY" -m venv .venv || {
  rm -rf .venv; echo "Could not create the virtual environment. On Debian, Ubuntu or Mint run: sudo apt install python3-venv" >&2; exit 1; }
.venv/bin/python -m pip install --disable-pip-version-check -r requirements.txt
mkdir -p data && chmod 700 data
chmod +x soc
echo
echo "Installed. Try the demo:      ./soc demo"
echo "Monitor this computer:        ./soc"
