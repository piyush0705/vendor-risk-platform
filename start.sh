#!/usr/bin/env bash
# VendorShield - one-command setup & launch (Linux / macOS)
#   ./start.sh            install dependencies (first run) and start the app
#   ./start.sh --reset    reload the demo data, then start
set -e
cd "$(dirname "$0")"

PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
    PY="$c"; break
  fi
done
if [ -z "$PY" ]; then
  echo "ERROR: Python 3.10 or newer is required. Install it from https://www.python.org/downloads/ and re-run." >&2
  exit 1
fi

if [ ! -x .venv/bin/python ]; then
  echo "Creating virtual environment with $($PY --version)..."
  rm -rf .venv
  "$PY" -m venv .venv
fi
echo "Installing / verifying dependencies..."
.venv/bin/python -m pip install -q --upgrade pip
.venv/bin/python -m pip install -q -r requirements.txt

if [ "$1" = "--reset" ]; then
  .venv/bin/python seed.py
fi

export PORT="${PORT:-5000}"
URL="http://127.0.0.1:${PORT}"
echo
echo "  VendorShield is starting at $URL"
echo "  Login: admin / Admin@123   (Ctrl+C to stop)"
echo
( sleep 3; (command -v xdg-open >/dev/null && xdg-open "$URL") || (command -v open >/dev/null && open "$URL") ) >/dev/null 2>&1 &
exec .venv/bin/python run.py
