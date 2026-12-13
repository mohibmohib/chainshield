# ChainShield Local Windows Launcher (Option B - No Docker)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Running database migrations..." -ForegroundColor Cyan
Push-Location (Join-Path $Root "backend")
& ".\.venv\Scripts\alembic.exe" upgrade head
Pop-Location

Write-Host "Starting FastAPI backend on http://localhost:8000 ..." -ForegroundColor Green
Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "Set-Location '$Root\backend'; .\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000"
)

Write-Host "Starting Next.js frontend on http://localhost:3000 ..." -ForegroundColor Green
Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "Set-Location '$Root\frontend'; npm run dev"
)

Write-Host "ChainShield is starting! Open http://localhost:3000 in your browser." -ForegroundColor Yellow
