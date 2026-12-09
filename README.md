# Mehfooz Cargo: software side

Secure monitoring for a cold-chain cargo truck. A Raspberry Pi 4 in the truck sends encrypted sensor readings to a server, and also guards itself against network floods. Every reading and every warehouse hand-over is also sealed on a public blockchain, so anyone can check later that the records were not changed. This repository holds all the software for the Final Year Project. There are five parts: they run on different machines but work as one system.

| Part | Folder | Runs on | What it does |
|---|---|---|---|
| **Pi side** (truck node) | [`pi/`](pi) | Raspberry Pi 4 | `node.py` sends a reading every 5 s over CoAP, protected by EDHOC + OSCORE. `guard.py` watches UDP 5683, detects floods and blocks them in the Linux kernel (nftables) |
| **Server side** | [`server/`](server) | laptop | `server.py` runs the EDHOC handshake, decrypts and checks every reading (rejects tampered, replayed or unencrypted ones) and stores the good ones in SQLite, and also in PostgreSQL (with a salt and its OSCORE key id + sequence number) when `DATABASE_URL` is set, for blockchain sealing by chain-core (Req3). `hop.py` is the untrusted network in between: it forwards packets but holds no key |
| **Attacker side** | [`attacker/`](attacker) | laptop | `flood.py` sends real floods from the terminal, `attack_console.py` does the same from a web page, `attack_tests.py` runs 5 crypto attacks |
| **Blockchain** (Req3) | [`blockchain/chain-core/`](blockchain/chain-core) | laptop + Sepolia | `seal` hashes the readings in PostgreSQL (SHA-256, salted) and seals them in RFC 6962 Merkle batches, one root per transaction; hand-overs (GATE_IN / GATE_OUT) are sealed one by one. `verify` names every edited, deleted or inserted record. Contract `CargoAnchor.sol` (Solidity, Foundry) |
| **Web app** | [`webapp/`](webapp) | browser on the laptop | `dashboard/` shows the live readings and security counters, `attack-console/` shows the attacker and the Pi side by side |
| shared | [`common/`](common) | both | `edhoc_creds.py`: identities and keys for the EDHOC handshake |

```mermaid
flowchart LR
  subgraph PI["Raspberry Pi 4 (truck)"]
    N["pi/node.py<br/>readings, EDHOC + OSCORE"]
    G["pi/guard.py<br/>flood detector"]
    K[("nftables<br/>kernel drop")]
    G -- "adds attacker IP" --> K
  end
  subgraph LAP["Laptop"]
    H["server/hop.py<br/>untrusted relay, no key"]
    S["server/server.py<br/>decrypt, check, SQLite + PostgreSQL"]
    A["attacker/flood.py<br/>attack_console.py"]
    T["attacker/attack_tests.py"]
  end
  W["webapp/<br/>dashboard + attack console"]
  P[("PostgreSQL<br/>readings + hand-overs, salted")]
  C["blockchain/chain-core<br/>seal: Merkle batches<br/>verify: names changes"]
  E[("Sepolia / Anvil<br/>CargoAnchor: roots only")]
  N -- "CoAP/UDP 5683, encrypted" --> H --> S
  S --> W
  S --> P --> C -- "1 root per batch" --> E
  A -- "flood UDP 5683" --> K
  K -. "only under the limit" .-> G
  G -- "live stats :8096" --> W
  T -- "tamper / replay / rogue" --> H
```

## Project plan and the 9 Dec hardware design

The main plan of the project (what we build, who builds what, how it proceeds) and the newest updates are in
[`project-plan/`](project-plan). On 9 Dec 2026 the truck hardware changed (planned, not built yet):

1. **Power:** the 12 V side (Peltier coolers, fans, ESP32s) runs on a Li-ion pack, off the wall; the Pi 4 runs on its own power banks. The coolers run only on a demo button.
2. **Sensors:** one ESP32 board (Wi-Fi + Bluetooth) per cargo zone reads that zone's probes, humidity sensor and door switch and feeds the Pi. The Pi still encrypts and sends every reading.
3. **Hop (proposed):** the hop gets its own laptop, separate from the server, with the Wi-Fi router as the network in between.

Full note with status tags, wiring and open questions: [`project-plan/hardware/DESIGN_UPDATES.md`](project-plan/hardware/DESIGN_UPDATES.md). Newest first: [`project-plan/UPDATES.md`](project-plan/UPDATES.md).

## Three ways to show it

| Level | What you see | How to start it |
|---|---|---|
| **1. Raw terminal** | Two terminals: the laptop prints every packet it sends, the Pi prints what arrives, the moment it detects the flood, the exact `nft` command and the kernel drop counter | VS Code: *Terminal > Run Task > DEMO 1*, or double-click `scripts/DEMO 1 - raw terminal.cmd`. On the Pi desktop: *1 Flood guard - live terminal* |
| **2. Attack console** | The same attack code running live in a web page: packets on the wire, the code lines that run, both sides' counters, a 60 s chart and a report per attack | *DEMO 2* task, or `scripts/DEMO 2 - attack console.cmd`, then open http://127.0.0.1:8095 |
| **3. Web app** | The truck dashboard: live compartment temperatures, humidity, door, GPS position, the server's security checks, what the hop can and cannot see, attack buttons | *DEMO 3* task, or `scripts/DEMO 3 - web app.cmd`, then open http://127.0.0.1:8080 |

![Pi 4 screen: pi/guard.py detecting a 2000 pkt/s flood from the laptop and blocking it with nftables](docs/screenshots/pi_guard_terminal.png)

The step-by-step script is in [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md), and the measured numbers are in [`docs/RESULTS.md`](docs/RESULTS.md).

## Setup

**Laptop (Windows, Python 3.11)**
```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup_laptop.ps1
.venv\Scripts\python common\edhoc_creds.py      # once: makes keys/edhoc/*  (git-ignored)
```
Copy `keys/edhoc/node.key`, `node.ccs` and `server.ccs` to the Pi's `keys/edhoc/`, then delete `node.key` from the laptop.

**Pi 4 (Raspberry Pi OS 64-bit, Python 3.13)**
```bash
git clone https://github.com/Riyan-420/FYP-SOFTWARE-SIDE.git ~/Desktop/FYP-SOFTWARE-SIDE
cd ~/Desktop/FYP-SOFTWARE-SIDE && bash pi/install.sh     # venv, 2 services, desktop launchers
nano pi/node.env                                         # HOP=<laptop IP>
```
`guard.py` needs passwordless `sudo nft` (our Pi image gives the main user passwordless sudo).

**Blockchain part (laptop):** needs PostgreSQL, Foundry and its own Python venv. Every step, the settings files
(kept outside the repo, `MEHFOOZ_SECRETS`) and the demo commands are in
[`blockchain/chain-core/README.md`](blockchain/chain-core/README.md). In short: start the database, start
`server.py` with `DATABASE_URL` set, then `python -m chaincore.deploy` and `python -m chaincore.seal --watch`.

**Keeping both machines on the same code:** commit on the laptop, then run the *Sync* task (`scripts/sync_pi.ps1`). It pushes to GitHub, and the Pi pulls the same commit and restarts its services.

## Security results (measured, see docs/RESULTS.md)

- Every reading is encrypted and authenticated (EDHOC method 3, cipher suite 2: AES-CCM-16-64-128, P-256). The hop sees only headers and ciphertext.
- 5 out of 5 crypto attacks rejected: 1-bit tamper, replay, plaintext, rogue node, replay after re-key.
- Flood at 2000 packets/s: detected after 27 ms, the firewall rule took about 48 ms to add, and 98.7 to 99.4% of the flood was dropped in the Pi's kernel. The truck kept reporting during the attack.

- Blockchain (Sepolia, live Pi data): every batch costs 142,792 gas whatever its size, so bigger batches are cheaper
  per reading but leave readings unprotected longer: 30 s batches cost 22,399 gas per reading (unprotected up to 50 s),
  600 s batches 1,231 gas (up to 619 s). 356 of 356 sealed readings verified; every tampered record named
  (edit, delete, insert, swap, hand-over edit). 7 contract tests and 31 Python tests pass.

## Honest limits

- Sensor values are **simulated** until the hardware is fitted; only the Pi CPU temperature is real.
- The flood rule is a fixed rate (more than 50 packets/s from one IP), so a slow attack gets under it. A machine-learning detector at the hop is being built to close that gap (branch `req2-ml-detector`, not merged).
- The hop is a plain UDP relay on the laptop, not a separate device. Proposed (9 Dec): the hop on its own laptop, separate from the server.
- A reading can be changed before its batch is sealed, and the server holds the sealing wallet, so the blockchain shows
  that a reading was not changed **after** sealing. Hand-overs are added from the command line until the QR phone app exists.
- Run the attack tools only against your own devices on your own network. `flood.py` refuses public IP addresses and caps the rate at 5000 packets/s and the length at 60 s.

## Roadmap

1. Cipher comparison on the Pi: AES-CCM vs ChaCha20-Poly1305 vs Ascon.
2. ML intrusion detector at the hop (Req2), using only what OSCORE leaves visible. In progress on branch `req2-ml-detector`; the Pi times the final model.
3. ~~Tamper-evident log of readings (blockchain layer).~~ Done: `blockchain/chain-core`. Next: QR phone app for hand-overs, a public verification page.
4. Real sensors: one ESP32 per cargo zone with DS18B20 probes, a DHT22 and a door reed switch, feeding the Pi; NEO-6M GPS, clock and motion sensor on the Pi. Li-ion power for the truck. See [`project-plan/`](project-plan).
