# Pi side (Raspberry Pi 4 in the truck)

| File | What it does |
|---|---|
| `node.py` | Truck node. Every 5 s it builds a reading (simulated sensors + real CPU temperature) and POSTs it over CoAP. The first request runs an EDHOC handshake; later ones reuse the OSCORE session. It runs as the `mehfooz-node` service |
| `guard.py` | Flood guard. Listens on UDP 5683, keeps a 1 s window of packets per IP, and when there are more than 50 adds the IP to the nftables set `inet mehfooz_guard blocked` for 30 s. Prints a raw log and streams live stats on port 8096. Standard library only. It runs as the `mehfooz-guard` service |
| `run_guard_in_terminal.sh` | Stops the service and runs `guard.py` in your terminal so the log is visible; Ctrl+C starts the service again |
| `show_node_log.sh` | Live log of the node service (`data/node.log`; the guard service writes `data/guard.log`) |
| `install.sh` | One-time setup: venv, services, desktop launchers |
| `systemd/`, `desktop/` | Templates that `install.sh` fills in with the repo path |

See the firewall the guard manages: `sudo nft list table inet mehfooz_guard`
