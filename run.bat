@echo off
setlocal
title CyberTrace AI - Launcher

REM ===================================================================
REM  CyberTrace AI - one-click launcher (no database server, no passwords)
REM  The database is the file backend\cybertrace.db, created automatically.
REM    App : http://localhost:5173
REM    API : http://localhost:8000/docs
REM  Groupmates on the same Wi-Fi/LAN can open the "Network" address shown below.
REM ===================================================================

set "ROOT=%~dp0"
set "BACKEND=%ROOT%backend"
set "VENV_PY=%BACKEND%\.venv\Scripts\python.exe"
cd /d "%ROOT%"

echo.
echo === [1/4] Checking prerequisites ===
where python >nul 2>&1 || (echo ERROR: Python is not installed or not on PATH. Install it from python.org and tick "Add to PATH". & goto :fail)
where npm >nul 2>&1 || (echo ERROR: Node.js is not installed or not on PATH. Install it from nodejs.org. & goto :fail)
echo OK

echo.
echo === [2/4] Backend packages ===
if not exist "%VENV_PY%" (
    echo Creating Python environment ^(first run only, takes a few minutes^)...
    python -m venv "%BACKEND%\.venv" || goto :fail
    "%VENV_PY%" -m pip install --upgrade pip || goto :fail
)
"%VENV_PY%" -m pip install -q -r "%BACKEND%\requirements.txt" || goto :fail
echo OK

echo.
echo === [3/4] Frontend packages ===
if not exist "%ROOT%node_modules" (
    call npm install --no-audit --no-fund || goto :fail
)
echo OK

echo.
echo === [4/4] Starting servers ===
REM Stop servers left over from an earlier run so the ports are free.
powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort 8000,5173 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }"
start "CyberTrace Backend (port 8000)" /D "%BACKEND%" cmd /c ""%BACKEND%\start_backend.bat""
start "CyberTrace Frontend (port 5173)" /D "%ROOT%" cmd /k "npm run dev -- --host 0.0.0.0 --port 5173 --strictPort"

echo Waiting for the backend and frontend to start (up to 90 seconds)...
powershell -NoProfile -Command "$end=(Get-Date).AddSeconds(90); while((Get-Date) -lt $end){ $b=Test-NetConnection localhost -Port 8000 -InformationLevel Quiet -WarningAction SilentlyContinue; $f=Test-NetConnection localhost -Port 5173 -InformationLevel Quiet -WarningAction SilentlyContinue; if($b -and $f){exit 0}; Start-Sleep 2 }; exit 1"
if errorlevel 1 (
    echo.
    echo WARNING: the backend did not start. Look at the "CyberTrace Backend" window for the error.
)
start "" http://localhost:5173

echo.
echo CyberTrace AI is running.
echo   On this computer : http://localhost:5173
for /f "usebackq delims=" %%I in (`powershell -NoProfile -Command "(Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | Select-Object -First 1).IPv4Address.IPAddress"`) do echo   Network (groupmates on same Wi-Fi^) : http://%%I:5173
echo   Database file    : %BACKEND%\cybertrace.db
echo.
echo If Windows Firewall asks, allow access on Private networks so groupmates can connect.
echo Close the two server windows to stop the app.
echo Tip: do not click inside the server windows - Windows pauses a program while text is selected there.
echo.
pause
exit /b 0

:fail
echo.
echo Startup aborted.
pause
exit /b 1
