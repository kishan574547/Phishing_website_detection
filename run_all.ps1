# ==============================================================================
# Machine Learning-Based Phishing Website Detection System
# Full Pipeline Verification & Multi-Service Launcher (PowerShell)
# ==============================================================================

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host " PhishShield: ML-Based Phishing Website Detection System" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan

# Check compilation of C module
Write-Host "`n[1/4] Checking C99 Native Lexical Engine..." -ForegroundColor Yellow
if (-not (Test-Path "$ScriptDir\c_engine\c_engine.exe")) {
    cmd /c "$ScriptDir\c_engine\build.bat"
} else {
    Write-Host "  -> C engine verified: $ScriptDir\c_engine\c_engine.exe" -ForegroundColor Green
}

# Run unit tests
Write-Host "`n[2/4] Running Pytest Verification Suite (47 Tests)..." -ForegroundColor Yellow
python -m pytest tests/ -v

# Start backend with explicit working directory
Write-Host "`n[3/4] Starting FastAPI Backend on http://127.0.0.1:8000 ..." -ForegroundColor Green
Start-Process powershell -WorkingDirectory $ScriptDir -ArgumentList "-NoExit", "-Command", "python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"

# Start frontend with explicit working directory
Write-Host "`n[4/4] Starting Vite React Frontend Dashboard on http://localhost:5173 ..." -ForegroundColor Green
Start-Process powershell -WorkingDirectory "$ScriptDir\frontend" -ArgumentList "-NoExit", "-Command", "npm run dev"

Write-Host "`nWaiting 3 seconds for web services to initialize..." -ForegroundColor Cyan
Start-Sleep -Seconds 3

Write-Host "Opening web browser to http://localhost:5173 ..." -ForegroundColor Green
Start-Process "http://localhost:5173"

Write-Host "`n==============================================================================" -ForegroundColor Cyan
Write-Host " Services running in separate windows:" -ForegroundColor Cyan
Write-Host "  -> Dashboard:        http://localhost:5173"
Write-Host "  -> Backend API:      http://127.0.0.1:8000 (Swagger: http://127.0.0.1:8000/docs)"
Write-Host "==============================================================================" -ForegroundColor Cyan
