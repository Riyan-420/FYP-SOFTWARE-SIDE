@echo off
rem Web attack console: same attack code as flood.py, Pi numbers read straight from the Pi.
cd /d "%~dp0.."
start "" http://127.0.0.1:8095
.venv\Scripts\python attacker\attack_console.py --pi mehfooz-node.local
