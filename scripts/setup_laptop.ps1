# One-time laptop setup (from the repo root):  powershell -ExecutionPolicy Bypass -File scripts\setup_laptop.ps1
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not (Test-Path .venv)) { py -3.11 -m venv .venv }
.\.venv\Scripts\python -m pip install -q -r requirements-laptop.txt
if (-not (Test-Path keys\edhoc\server.key)) {
  Write-Host "No EDHOC keys yet: run  .venv\Scripts\python common\edhoc_creds.py  then copy keys\edhoc\node.key + *.ccs to the Pi" -ForegroundColor Yellow
}
Write-Host "Laptop side ready." -ForegroundColor Green
