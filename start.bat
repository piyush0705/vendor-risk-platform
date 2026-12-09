@echo off
REM Windows setup & launch
cd /d %~dp0
if not exist .venv ( python -m venv .venv )
.venv\Scripts\pip install -q -r requirements.txt
echo VendorShield running at http://127.0.0.1:5000  (login: admin / Admin@123)
.venv\Scripts\python run.py
