# Mehfooz Cargo: the project plan

This folder holds the main plan of the Final Year Project: what we are building, who builds what, how the work
proceeds, and the latest design. The code lives in the rest of this repository.

- Newest changes first: [UPDATES.md](UPDATES.md)
- The 9 Dec 2026 hardware design (Li-ion power, ESP32 zone nodes, hop layout): [hardware/DESIGN_UPDATES.md](hardware/DESIGN_UPDATES.md)

## 1. What we are building

**"The medicine truck that can prove its journey."** A model cold-chain truck (about 5 ft long, truck-art body, clear
acrylic sides) carries a Raspberry Pi 4. Each cargo zone has its own sensors. Every reading is encrypted where it is
taken (EDHOC + OSCORE over CoAP/UDP). An untrusted hop forwards it without being able to read it and watches the
traffic for attacks. The server checks and stores each reading, and readings and warehouse hand-overs are sealed as
hashes on a public blockchain that anyone can check.

Technology cannot stop fake medicine, but it can make the genuine medicine's journey provable.

**Truck encrypts. Hop watches. Chain remembers.**

## 2. The system

Solid boxes are built and in `main`. Boxes marked *planned* come from the 9 Dec design and are not built yet.

```mermaid
flowchart LR
  subgraph TRUCK["Model truck"]
    Z["ESP32 x3, one per zone (planned)<br/>probes, humidity, door,<br/>cooler switch"]
    PI["Raspberry Pi 4<br/>node.py: package + encrypt<br/>guard.py: flood guard"]
    PWR["Li-ion pack 3S3P (planned)<br/>coolers, fans, ESP32s"]
    PB["Power bank (planned)<br/>Pi 4 only"]
    Z -- "link: Wi-Fi or wired (open)" --> PI
    PWR -.-> Z
    PB -.-> PI
  end
  R["Wi-Fi router<br/>'the wild'"]
  H["Hop<br/>relay, no keys<br/>ML detector (Req2, in progress)"]
  S["Server<br/>EDHOC + OSCORE checks<br/>SQLite + PostgreSQL"]
  C["chain-core<br/>Merkle batches"]
  E[("Sepolia<br/>CargoAnchor")]
  W["Dashboard +<br/>attack console"]
  PI -- "CoAP/UDP 5683, encrypted" --> R --> H --> S
  S --> W
  S --> C --> E
```

| # | Part | What it does | Status | Owner |
|---|---|---|---|---|
| 1 | ESP32 zone nodes (Z1, Z2, Z3) | Read each zone's temperature probes, humidity sensor and door switch | Planned. Boards on the 10 Dec shopping list | Zainab (hardware) |
| 2 | Truck node, Pi 4 | Packages and encrypts each reading, guards itself against floods | Built. Sensor values still simulated | Riyan, Zainab |
| 3 | Untrusted hop | Relays packets without keys; the ML detector watches the traffic | Relay built. Detector in progress on branch `req2-ml-detector` | Arsalan |
| 4 | Server + dashboard | Checks, decrypts and stores each reading | Built | Abdul Rehman, Riyan |
| 5 | Blockchain | Seals readings in Merkle batches and hand-overs one by one; `verify` names every changed record | Built (`blockchain/chain-core`) | Abdul Rehman |
| 6 | Warehouse QR app | GATE IN / GATE OUT scans record each hand-over | Planned. Hand-overs come from the command line today | Abdul Rehman |
| 7 | Attack lab | Floods and 5 crypto attacks, on our own devices only | Built | Arsalan |
| 8 | Truck power | Li-ion pack for the 12 V side, power banks for the Pi | Planned (9 Dec design) | Zainab (hardware) |

## 3. Research questions

| Req | Question | Owner | Target | Where it stands |
|---|---|---|---|---|
| Req1 | What does protection cost on IoT hardware? AES-CCM vs ChaCha20-Poly1305 vs Ascon on the Pi | Riyan | each protected reading fits one UDP datagram | Size target met (about 204 B). Timing comparison not started |
| Req2 | Can the hop detect attacks it cannot read? Traffic patterns only vs full data, same models | Arsalan | F1 of 0.90 or more on our own attacks | Capture, features and attack runner on branch `req2-ml-detector` (self-checks pass). Not trained yet |
| Req3 | Is tampering always caught? Edit logs and custody records on purpose | Abdul Rehman | 100 % of edited records detected | Built: 356 of 356 sealed readings verified, every tampered record named |
| Truck | Climate control stays local and works without the network | Zainab | first encrypted packet | Met 7 Dec. Real sensors and the Li-ion power come next |

## 4. How the project proceeds

| # | Phase | Status |
|---|---|---|
| 1 | Pivot and research: cyber security + blockchain core, truck as the testbed (Sep to Oct 2026) | Done |
| 2 | Truck design: CAD model in Autodesk Fusion, maker brief for CAST PRO (by 11 Nov) | Done. Motors, battery bay and cable holes are still placeholders in the model |
| 3 | Secure link on real hardware: first encrypted packet, EDHOC, 5 of 5 crypto attacks rejected (7 Dec) | Done |
| 4 | Flood guard on the Pi, this repository, three demo levels, team guide (8 Dec) | Done |
| 5 | Blockchain sealing (Req3) and PostgreSQL storage (9 Dec) | Done. QR app and a public verification page next |
| 6 | Hardware design update: Li-ion power, ESP32 zone nodes, Pi on power banks (9 Dec) | Decided. Parts on the 10 Dec shopping list |
| 7 | Req2 ML detector: capture, dataset, training, live detector at the hop | In progress (branch `req2-ml-detector`) |
| 8 | Bench tests: cooler power draw, the 2 to 3 °C drop, power banks on the Pi, buck converter set to 5.0 V | Next |
| 9 | Real sensors on the ESP32s, the link to the Pi, local cooler control | Next. The link type is still open |
| 10 | Req1 cipher comparison on the Pi | Next |
| 11 | Hop on its own laptop, attack demo through the hop | Proposed |
| 12 | Truck build and integration, then report and open house | Later |

Roadmap from the V7 slides: Oct first packet · Nov to Dec ciphers and Req1 · Dec to Jan attack lab and Req2 ·
Jan to Feb custody and Req3 · Feb to Apr truck and integration · Apr to May report and open house.

## 5. Decisions and open questions

Decided on 9 Dec 2026:

1. The Peltier coolers run only on a demo button, to show a 2 to 3 °C drop.
2. The 12 V side (coolers, fans, ESP32s) runs on Li-ion cells, off the wall.
3. The Pi 4 runs on its own 10,000 mAh power banks (2, swapped in turn).
4. One ESP32 with Wi-Fi and Bluetooth per cargo zone feeds that zone's sensor data to the Pi.

Still open (details in [hardware/DESIGN_UPDATES.md](hardware/DESIGN_UPDATES.md)):

1. ESP32 to Pi: Wi-Fi or a wired serial link over the 6-core cable?
2. Hop: its own laptop (separate from the server), a second Pi, or keep the single laptop?
3. Power bank swap reboots the Pi: accept it, or buy a bank with pass-through charging?
4. Should the hop also block attacks, or only detect them?
5. Driving demo with small motors: yes or no?
6. Hop traffic capture on a Windows laptop: tcpdump needs Linux.

## 6. What is in this folder

| Path | What |
|---|---|
| [UPDATES.md](UPDATES.md) | Log of changes, newest first |
| [hardware/DESIGN_UPDATES.md](hardware/DESIGN_UPDATES.md) | The 9 Dec hardware design: power, ESP32 zone nodes, hop, attack demo, open items |
| [hardware/Design Updates 9 Dec.pdf](hardware/Design%20Updates%209%20Dec.pdf) | The same note as a printable PDF (`.html` = its source) |
| [hardware/Li-ion Shopping List.pdf](hardware/Li-ion%20Shopping%20List.pdf) | What to buy, what to return, what stays, prices checked 9 Dec |
| [hardware/FYP PART LIST.pdf](hardware/FYP%20PART%20LIST.pdf) | The 7 Dec part list. Its power section (E1 to E3) and the sensor wiring to the Pi are replaced by the 9 Dec design; everything else still holds |
| [plans/OPEN_ITEMS.md](plans/OPEN_ITEMS.md) | What is not done yet, per requirement |
| [plans/PI_PLAN.md](plans/PI_PLAN.md) | How the Pi 4 was set up, and its plan |
| [plans/MAKER_BRIEF.md](plans/MAKER_BRIEF.md) | Brief for the truck maker |
| [plans/REQ2_DESIGN_NOTE.md](plans/REQ2_DESIGN_NOTE.md) | Design of the Req2 ML detector at the hop |

## 7. Rules that do not change

1. Keys never go into git: `keys/`, `data/` and `pi/node.env` are ignored.
2. Attack only our own devices on our own network.
3. Pull before you work, push when you finish. Commits go out in the teammate's own name, from their own terminal.
