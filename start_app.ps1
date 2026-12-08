# ==============================================================================
# Instant Launch: PhishShield Backend + Frontend + Browser (PowerShell)
# Automatically clears stale port bindings and starts all services cleanly.
# ==============================================================================
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

# Auto-clear any stuck/stale process on port 8000
$staleConn = Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue
if ($staleConn) {
    $pids = $staleConn.OwningProcess | Select-Object -Unique
    foreach ($p in $pids) {
        if ($p -gt 0) {
            Write-Host "Freeing occupied port 8000 (PID: $p)..." -ForegroundColor Yellow
            Stop-Process -Id $p -Force -ErrorAction SilentlyContinue
        }
    }
    Start-Sleep -Milliseconds 800
}

Write-Host "Starting PhishShield Backend on http://127.0.0.1:8000 ..." -ForegroundColor Green
Start-Process powershell -WorkingDirectory $ScriptDir -ArgumentList "-NoExit", "-Command", "python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"

# Check if Vite frontend is already running on 5173
$viteConn = Get-NetTCPConnection -LocalPort 5173 -State Listen -ErrorAction SilentlyContinue
if (-not $viteConn) {
    Write-Host "Starting PhishShield Frontend on http://localhost:5173 ..." -ForegroundColor Green
    Start-Process powershell -WorkingDirectory "$ScriptDir\frontend" -ArgumentList "-NoExit", "-Command", "npm run dev"
} else {
    Write-Host "Frontend is already active on http://localhost:5173" -ForegroundColor Green
}

Start-Sleep -Seconds 2
Write-Host "Opening browser..." -ForegroundColor Cyan
Start-Process "http://localhost:5173"
Write-Host "Done! PhishShield is live at http://localhost:5173" -ForegroundColor Green
