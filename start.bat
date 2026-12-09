@echo off
REM VendorShield - one-command setup and launch (Windows)
REM   start.bat           install dependencies (first run) and start the app
REM   start.bat --reset   reload the demo data, then start
setlocal
cd /d "%~dp0"
set PY=
where py >nul 2>nul && set PY=py -3
if not defined PY ( where python >nul 2>nul && set PY=python )
if not defined PY ( echo ERROR: Python 3.10+ not found. Install from https://www.python.org/downloads/ and tick "Add Python to PATH". & pause & exit /b 1 )
%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" || ( echo ERROR: Python 3.10 or newer is required. & pause & exit /b 1 )
if not exist .venv\Scripts\python.exe (
  echo Creating virtual environment...
  if exist .venv rmdir /s /q .venv
  %PY% -m venv .venv || ( pause & exit /b 1 )
)
echo Installing / verifying dependencies...
.venv\Scripts\python -m pip install -q --upgrade pip
.venv\Scripts\python -m pip install -q -r requirements.txt || ( echo Dependency installation failed. & pause & exit /b 1 )
if "%~1"=="--reset" .venv\Scripts\python seed.py
if not defined PORT set PORT=5000
echo.
echo   VendorShield is starting at http://127.0.0.1:%PORT%
echo   Login: admin / Admin@123   (close this window or press Ctrl+C to stop)
echo.
start "" /b cmd /c "timeout /t 3 >nul & start http://127.0.0.1:%PORT%"
.venv\Scripts\python run.py
pause
