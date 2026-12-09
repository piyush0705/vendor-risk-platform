#!/usr/bin/env bash
# One-command setup & launch: creates venv, installs dependencies, seeds demo data on first run, starts the server.
set -e
cd "$(dirname "$0")"
if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
.venv/bin/pip install -q -r requirements.txt
echo "VendorShield running at http://127.0.0.1:${PORT:-5000}  (login: admin / Admin@123)"
exec .venv/bin/python run.py
