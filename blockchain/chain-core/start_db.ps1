# Start (or stop) the Mehfooz project PostgreSQL server: localhost:5434.
# Its folder is $env:MEHFOOZ_PG_DATA if set, otherwise 'mehfooz-pg' in your home folder (data\ and server.log inside).
# It is not a Windows service, so run this once after each reboot. No admin rights needed.
#   .\start_db.ps1          start it (does nothing if already running)
#   .\start_db.ps1 -Stop    stop it
param([switch]$Stop)
$bin  = 'C:\Program Files\PostgreSQL\18\bin'
$root = if ($env:MEHFOOZ_PG_DATA) { $env:MEHFOOZ_PG_DATA } else { Join-Path $env:USERPROFILE 'mehfooz-pg' }
$data = Join-Path $root 'data'
$log  = Join-Path $root 'server.log'

& "$bin\pg_isready.exe" -h localhost -p 5434 -q
$running = ($LASTEXITCODE -eq 0)
if ($Stop) {
    if ($running) { & "$bin\pg_ctl.exe" stop -D $data -m fast | Out-Null; Write-Host 'Project database stopped.' }
    else { Write-Host 'Project database was not running.' }
    return
}
if ($running) { Write-Host 'Project database already running on localhost:5434.'; return }
# Start detached so this window can close (pg_ctl would otherwise keep the console attached).
Start-Process -FilePath "$bin\pg_ctl.exe" -ArgumentList @('start', '-D', "`"$data`"", '-l', "`"$log`"") -WindowStyle Hidden
for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Milliseconds 500
    & "$bin\pg_isready.exe" -h localhost -p 5434 -q
    if ($LASTEXITCODE -eq 0) { Write-Host 'Project database running on localhost:5434.'; return }
}
throw "Project database did not start: see $log"
