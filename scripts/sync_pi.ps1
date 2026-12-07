# Push this repo to GitHub, then make the Pi pull the same commit and restart its services.
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
git push
ssh mehfooz-node "cd ~/Desktop/FYP-SOFTWARE-SIDE && git pull --ff-only && systemctl --user restart mehfooz-node mehfooz-guard && git log -1 --oneline"
Write-Host "laptop:" (git log -1 --oneline)
