@echo off
REM ==============================================================================
REM Machine Learning-Based Phishing Website Detection System
REM Full Pipeline Verification & Multi-Service Launcher
REM ==============================================================================

cd /d "%~dp0"

echo ==============================================================================
echo [1/5] Checking Python Dependencies...
echo ==============================================================================
python -m pip install -r requirements.txt >nul 2>&1

echo ==============================================================================
echo [2/5] Compiling C99 Native Lexical Engine...
echo ==============================================================================
if exist "c_engine\build.bat" (
    call "c_engine\build.bat"
)

echo ==============================================================================
echo [3/5] Running End-to-End Pytest Verification Suite (47 Tests)...
echo ==============================================================================
python -m pytest tests/ -v
if %ERRORLEVEL% NEQ 0 (
    echo [WARNING] Some tests reported issues, but proceeding with service launch.
)

echo ==============================================================================
echo [4/5] Starting FastAPI Backend on http://127.0.0.1:8000 ...
echo ==============================================================================
start "PhishShield FastAPI Backend" /d "%~dp0" cmd /k "python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"

echo ==============================================================================
echo [5/5] Starting Vite React Frontend Dashboard on http://localhost:5173 ...
echo ==============================================================================
start "PhishShield React Dashboard" /d "%~dp0frontend" cmd /k "npm run dev"

echo Waiting 3 seconds for services to initialize...
timeout /t 3 /nobreak >nul

echo Opening browser to http://localhost:5173 ...
start http://localhost:5173

echo ==============================================================================
echo Application running:
echo   - Frontend Dashboard: http://localhost:5173
echo   - Backend REST API:   http://127.0.0.1:8000 (Swagger: http://127.0.0.1:8000/docs)
echo ==============================================================================
pause
