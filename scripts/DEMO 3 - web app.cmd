@echo off
rem Server (EDHOC + OSCORE, SQLite) + hop (untrusted relay) + dashboard on http://127.0.0.1:8080
cd /d "%~dp0.."
start "Mehfooz server" .venv\Scripts\python server\server.py
start "Mehfooz hop" .venv\Scripts\python server\hop.py
timeout /t 3 /nobreak >nul
start "" http://127.0.0.1:8080
