@echo off
rem Windows Terminal split in two: left = Pi guard over SSH, right = laptop attacker prompt.
set REPO=%~dp0..
wt -M -w new --title "PI 4 - flood guard (pi/guard.py)" ssh -t mehfooz-node ~/Desktop/FYP-SOFTWARE-SIDE/pi/run_guard_in_terminal.sh ; split-pane -V --title "LAPTOP - attacker (attacker/flood.py)" -d "%REPO%" powershell -NoExit -Command "Write-Host 'Laptop attacker. Try:' -ForegroundColor Red \; Write-Host '  .venv\Scripts\python attacker\flood.py --mode coap_flood --rate 2000 --seconds 10' \; Write-Host '  .venv\Scripts\python attacker\flood.py --mode low_rate' \; Write-Host '  .venv\Scripts\python attacker\flood.py --mode single'"
