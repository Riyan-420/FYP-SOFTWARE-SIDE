# Web app

| Page | Served by | URL |
|---|---|---|
| `dashboard/index.html` | `server/server.py` (+ `server/hop.py` for the hop panel and attack buttons) | http://127.0.0.1:8080 |
| `attack-console/index.html` | `attacker/attack_console.py`; the right half reads `pi/guard.py` directly on the Pi, port 8096 | http://127.0.0.1:8095 |

Plain HTML + JavaScript with no build step and no external libraries, so it works offline.
