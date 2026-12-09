# Mehfooz Cargo: updates, newest first

## 9 Dec 2026: hardware design change

The truck moves off wall power. Full note with figures, wiring and status tags:
[hardware/DESIGN_UPDATES.md](hardware/DESIGN_UPDATES.md). Shopping list for 10 Dec:
[hardware/Li-ion Shopping List.pdf](hardware/Li-ion%20Shopping%20List.pdf).

**Decided**

1. The Peltier coolers run only on a demo button, to show a 2 to 3 °C drop. Everything else runs all the time.
2. The 12 V side (coolers, fans, ESP32s) runs on Li-ion cells, off the wall.
3. The Pi 4 runs on its own 10,000 mAh power banks, 2 of them, swapped in turn.
4. One ESP32 board with Wi-Fi and Bluetooth per cargo zone (Z1, Z2, Z3) reads that zone's probes, humidity sensor and
   door switch and feeds the data to the Pi. 4 boards are on the 10 Dec shopping list: 3 in use, 1 spare.

**Proposed**

1. A 3S3P pack (9 high-drain 18650 cells, 9 to 12.6 V) with a 3S 40 A BMS, a 15 A main fuse, a DC main switch and a
   12.6 V charger.
2. The Z1 and Z2 ESP32s switch their own cooler through the existing MOSFET modules.
3. Hop and server on two separate laptops, with the Wi-Fi router as the network between truck and hop.
4. Return the two 12 V 10 A wall supplies and the power strip (they cannot charge lithium and have no job on the truck).

**Open:** ESP32 to Pi link, power bank swap, blocking at the hop, driving demo, hop capture tool on Windows.

**What it replaces in the 7 Dec part list:** section E1 to E3 (two 12 V 10 A wall supplies, the Pi wall supply on the
truck, the power strip) and the plan to wire every sensor straight to the Pi. All sensors, Peltier kits, fans, MOSFET
modules, fuse holders, wire and cable stay.

## 9 Dec 2026: Req2 ML detector work pushed to its own branch

Branch `req2-ml-detector` (not merged): the `req2/` package (capture, features, labels, attack runner, campaign
schedules, models, live detector), `docs/REQ2_SETUP.md`, `requirements-ml.txt`, and changes to `pi/node.py`,
`server/hop.py` and `server/server.py`. `python -m req2.selfcheck` and `python -m req2.test_req2` both pass.
It is not trained yet. The branch starts from commit `791f122`, so it needs a rebase onto `main` before it can merge
(`server/server.py` changed on both sides).

To resume: `git fetch` then `git checkout req2-ml-detector`.

## 9 Dec 2026: blockchain sealing (Req3) in main

PostgreSQL storage in `server/server.py`, and `blockchain/chain-core`: SHA-256 with a salt per record, RFC 6962
Merkle batches on Sepolia, hand-overs sealed one by one, `verify` names every changed record. 356 of 356 sealed
readings verified. Details: [blockchain/chain-core/README.md](../blockchain/chain-core/README.md).

## 8 Dec 2026: flood guard and this repository

Live flood guard on the Pi (nftables kernel drop). Code moved into this repository, three demo levels, team guide
`docs/HOW_IT_WORKS.md` + PDF.

## 7 Dec 2026: hardware work starts

One Raspberry Pi 4B (4 GB) set up. Milestone 1: an encrypted packet, the hop sees only ciphertext, tamper and replay
rejected. Milestone 2: EDHOC replaces pre-shared keys, 5 of 5 crypto attacks rejected. Decision: one Pi only, so the
hop and the attacker run on the laptop. First part list made: [hardware/FYP PART LIST.pdf](hardware/FYP%20PART%20LIST.pdf).
