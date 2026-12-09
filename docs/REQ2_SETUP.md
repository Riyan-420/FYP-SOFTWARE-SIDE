# Req2 ML detector: setup and roles (Mac and Windows)

Any laptop can take any role. Commands are the same on both systems except where a table shows two columns. Run everything from the repo root, on the `req2-ml-detector` branch.

## 1. Install (once per laptop)

| | Mac | Windows (PowerShell) |
|---|---|---|
| venv | `python3 -m venv .venv` | `py -3.11 -m venv .venv` |
| packages | `.venv/bin/pip install -r requirements-laptop.txt -r requirements-ml.txt` | `.venv\Scripts\pip install -r requirements-laptop.txt -r requirements-ml.txt` |
| check | `.venv/bin/python -m req2.selfcheck` | `.venv\Scripts\python -m req2.selfcheck` |

Below, `PY` means `.venv/bin/python` on the Mac and `.venv\Scripts\python` on Windows.

The self-check prints the library versions, runs the parser checks, says whether ports 5683/udp, 8080 and 8081 are free, and whether packet capture is available. It must end with `selfcheck: OK`.

## 2. Hop role (receives the Pi's readings, records sessions, runs the live detector)

1. Lab keys, once: `PY common/edhoc_creds.py`. This writes `keys/edhoc/` (never committed).
2. Copy `keys/edhoc/node.key`, `node.ccs` and `server.ccs` to the Pi's `~/arsalan-req2/keys/edhoc/` (with `scp`).
3. Windows only: allow UDP 5683 inbound in Windows Firewall (needs admin).
4. The Pi must be reachable as `mehfooz-node` over SSH with your key (`~/.ssh/config`).
5. Record one session: `PY -m req2.runner --schedule req2/schedules/<file>.json --tag campaign --data-dir <data folder>`
   - It checks this laptop's IP, keeps the laptop awake, starts `server.py` and `hop.py` with logging, starts the lab node on the Pi pointed at this laptop, fires the hop-side attacks in the schedule, then stops everything and adds a row to `sessions.csv`.
   - Add `--capture en0` on a Mac to record packet headers (needs `sudo` for `tcpdump` without a password prompt). Windows: no capture unless the D13 measurement picks tshark.
   - Add `--attacker-log <file>` to copy the attacker laptop's episode log into the session.
6. Live detector: `PY server/server.py` and `PY server/hop.py --detector <model folder> --alert-log alerts.jsonl`. Alerts appear on the dashboard at http://127.0.0.1:8080.

## 3. Attacker role (only against the hop laptop, our own network)

`PY -m req2.attacks --target <hop IP> --cls flood --variant pulsing --seconds 60 --log attacker_log.jsonl`

- Classes and variants: `flood` (fast, udp, low_rate, pulsing, random_low, mimicry, multi), `scan` (tcp_fast, tcp_slow, udp_fast, coap_probe), `spoof` (plaintext, rogue; needs the hop's `keys/edhoc/server.ccs` copied to the attacker).
- Limits built in: private IPv4 targets only, at most 5000 packets/s, at most 60 s per episode.
- Tell the team before every attack run. Then send `attacker_log.jsonl` to the hop laptop.

## 4. Analysis role

- Window tables and integrity scan: `PY -m req2.dataset --data-dir <data folder> --tag campaign`
- Training and selection on validation: `PY -m req2.train --data-dir <data folder> --tag campaign`
- Final test, used once: add `--final`. This saves `results/detector.joblib`, `rules.joblib` and `detector_card.json`.
- Self-check with the model: `PY -m req2.selfcheck --model-dir <data folder>/results`

## 5. Rules for everyone

- The data folder comes from `--data-dir` or the `REQ2_DATA` setting. Default: `data/req2/` in the repo, which git ignores.
- Never commit `keys/`, `data/` or recorded sessions.
- On the Pi, only `~/arsalan-req2` is ours. Never touch the team's folders or services.
