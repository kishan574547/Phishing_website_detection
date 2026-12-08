@echo off
REM ==============================================================================
REM Instant Launch: PhishShield Backend + Frontend + Browser
REM Automatically clears stale port bindings and starts all services cleanly.
REM ==============================================================================
cd /d "%~dp0"

echo [1/3] Clearing any stale process on port 8000...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :8000') do (
    if not "%%a"=="" (
        taskkill /F /PID %%a >nul 2>&1
    )
)

echo [2/3] Starting PhishShield Backend on http://127.0.0.1:8000 ...
start "PhishShield FastAPI Backend" /d "%~dp0" cmd /k "python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"

echo [3/3] Starting PhishShield Frontend on http://localhost:5173 ...
start "PhishShield React Dashboard" /d "%~dp0frontend" cmd /k "npm run dev"

echo Waiting 2 seconds for services to initialize...
timeout /t 2 /nobreak >nul

echo Opening browser...
start http://localhost:5173
echo Done! App opened at http://localhost:5173
