@echo off
REM Runs the CyberTrace AI backend and restarts it automatically if it stops.
title CyberTrace Backend (port 8000)
cd /d "%~dp0"
:loop
echo [%date% %time%] Starting backend on http://0.0.0.0:8000 ...
".venv\Scripts\python.exe" -m uvicorn app.main:app --host 0.0.0.0 --port 8000
echo.
echo [%date% %time%] Backend stopped (error, if any, is shown above). Restarting in 5 seconds...
echo Close this window to stop the backend for good.
"%SystemRoot%\System32\timeout.exe" /t 5 /nobreak >nul
goto loop
