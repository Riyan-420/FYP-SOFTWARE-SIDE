# 05: What is not done yet (8 Dec 2026, updated 9 Dec 2026)

> **Update 9 Dec 2026: hardware design change.** Full note: `project-plan/hardware/DESIGN_UPDATES.md` in the code repo.
> - **Decided:** the Peltier coolers run only on a demo button; the 12 V side (coolers, fans, ESP32s) runs on Li-ion cells, off the wall;
>   the Pi 4 runs on its own 10,000 mAh power banks (2, swapped); one ESP32 (Wi-Fi + Bluetooth) per cargo zone reads that zone's sensors and feeds the Pi.
> - **Proposed:** a 3S3P pack (9 high-drain 18650 cells) with a 3S 40 A BMS, 15 A main fuse and 12.6 V charger; the Z1/Z2 ESP32s switch their own cooler;
>   hop and server on two separate laptops with the router as the network; return the two 12 V 10 A supplies and the power strip.
> - **Open:** ESP32 to Pi link (Wi-Fi or wired); power bank swap reboots the Pi; blocking at the hop; driving demo; hop capture tool on a Windows laptop.

## Software milestones still to build

| Req | What to build | Starting point | Notes |
|---|---|---|---|
| **Req3 blockchain** (Abdul Rehman). **Built 9 Dec:** `blockchain/chain-core` in `main` (Merkle batches on Sepolia, `verify`). Still to build: QR phone app, public verification page. | Hash each stored reading/trip log and each custody hand-over; anchor the hashes on a public testnet via a smart contract; a verifier that recomputes hashes and shows any edited record (target: 100% of edits caught). Warehouse QR app records hand-overs. | `server/server.py` stores readings in SQLite `data/readings.db`; add a hash-chain + anchoring job there | Which testnet is still open (confirm with co-supervisor Engr. Ahsan Shah). Deck V7 slide 10 argues "public testnet, not Fabric", but GIKI's blockchain center uses Fabric: be ready to defend the choice. Data never goes on chain, only hashes. A proper V5 hash (not the SHA-256 of empty input `e3b0...b855` that was wrongly on the V4 slide). |
| **Req2 ML detector** (Arsalan). **In progress 9 Dec:** branch `req2-ml-detector` (capture, features, attack runner; self-checks pass; not trained). | Detector at the hop using traffic features only (sizes, timing, rates, CoAP header fields: never the decrypted data), compared with a full-data model. Target F1 >= 0.90 on our own attacks. | `server/hop.py` sees every packet; `attacker/flood.py` has `low_rate` mode, which the fixed flood rule in `pi/guard.py` misses: the clearest motivation | Build a labelled dataset from our own attack runs (normal node traffic + each attack mode). |
| **Req1 ciphers** (Riyan) | Time AES-CCM vs ChaCha20-Poly1305 vs Ascon on the Pi 4 (and size per protected reading). | `pi/node.py`, `common/edhoc_creds.py`; current suite = AES-CCM-16-64-128 | Ascon in OSCORE is a draft (not novel); measure, don't claim. |
| **Real sensors** (Zainab) | One ESP32 per cargo zone reads that zone's probes, humidity sensor and door switch and feeds the Pi, which replaces the simulated values in `pi/node.py`. Coolers on a demo button (proposed: switched by the Z1/Z2 ESP32s). | `project-plan/hardware/DESIGN_UPDATES.md`, `Documents/FYP PART LIST.pdf` | ESP32 to Pi link (Wi-Fi or wired) still open. Parts on the 10 Dec shopping list. |
| Tamper-evident log | Hash-chained readings on the server (overlaps Req3). | `server/server.py` | |

## Hardware / truck

- CAD draft 3 v4 done; motors, battery pack and cable holes are placeholders. CAST PRO needs the final motor size and plate hole pattern before cutting.
- Power (decided 9 Dec): Li-ion for the 12 V side, power banks for the Pi. Proposed pack: 3S3P, 9 high-drain 18650 cells, 3S 40 A BMS. Still measure one Peltier kit on the bench to confirm the pack size.
- Pi needs a fan (77 °C under 60 s of load, passive heatsink only).

## Open questions (ask the humans, don't assume)

- Supervisor's name spelling: GIKI says "Dr. Salman Ahmed"; the deck says "Ahmad".
- Which blockchain testnet (co-supervisor).
- Date of the next presentation/defense.
- GitHub usernames of Arsalan and Zainab (for push access). Abdul Rehman = `ARFaisal-Rehman` (invite to FYP-SOFTWARE-SIDE was not sent yet on 8 Dec: Riyan has to run it).
- ~~Battery chemistry and capacity~~: Li-ion, 3S3P proposed (9 Dec). Open from 9 Dec: ESP32 to Pi link, power bank swap, blocking at the hop, driving demo, hop capture tool on Windows.

## Things that must keep working (check after every change)

```powershell
.venv\Scripts\python attacker\attack_tests.py          # must print 5/5
ssh mehfooz-node "tail -n 3 ~/Desktop/FYP-SOFTWARE-SIDE/data/node.log"   # must show "2.04 Changed stored"
```
and the three demo launchers in `scripts\` must still open.
