# Mehfooz Cargo: how everything works

*Team guide to the software side: what each part is, what each command does, and how to run the demos. Written 8 Dec 2026.*

---

## 1. What we are building, in one minute

A cold-chain cargo truck has to keep things like medicine and food in a set temperature range for the whole trip, and the owner has to be able to trust what the truck reports. Our truck carries one **Raspberry Pi 4**. The Pi:

1. **reads the compartments** (temperature, humidity, door, GPS) and sends a reading every 5 seconds to our server;
2. **encrypts and signs every reading**, so nobody on the network can read it, change it, replay an old one, or pretend to be our truck;
3. **guards itself** against network floods: it detects them in milliseconds and has the Linux kernel drop the attacker's packets.

The **laptop** plays three roles: the **server** that receives and checks the readings, the **untrusted network** in between, and the **attacker** we use to prove the defences work.

### Why this is hard

- **Small device, real crypto.** The Pi uses the protocols built for constrained IoT devices: **CoAP** (a lightweight web protocol over UDP), **OSCORE** (RFC 8613, encryption and authentication per message) and **EDHOC** (RFC 9528, a key exchange that gives fresh keys for every session). Most student IoT projects send plain JSON over HTTP or MQTT; ours sends about 204-byte encrypted UDP packets.
- **No shared password anywhere.** Each side has its own key pair. EDHOC lets them agree on fresh session keys, so stealing a past session key does not open other sessions.
- **The network in the middle is treated as hostile.** We built that middle hop ourselves (`hop.py`) and gave it "attacker buttons": flip a bit, replay a packet, replay an old session. The server catches every one.
- **The flood defence runs in the Linux kernel.** `guard.py` spots the flood and adds the attacker to an **nftables** block set. From then on the kernel drops those packets before our program even sees them. Measured: the limit was crossed within 26-29 ms, the rule went in 43-70 ms later, and 97-99% of a 2000 packets/s flood was dropped.
- **We had to fix the library.** aiocoap 0.4.17 has four bugs in its EDHOC code (listed in `docs/RESULTS.md`). We found them and worked around each one.

---

## 2. The big picture

```
   RASPBERRY PI 4 (in the truck)                      LAPTOP
 +--------------------------------+        +------------------------------------------+
 | pi/node.py                     |  CoAP  | server/hop.py      untrusted relay,      |
 |  reading every 5 s             |  UDP   |  :5683             holds no key          |
 |  EDHOC + OSCORE encrypted -----+------->|        |                                 |
 |                                |  5683  |        v                                 |
 | pi/guard.py                    |        | server/server.py   EDHOC handshake,      |
 |  watches UDP 5683              |        |  :5684  decrypt, check, SQLite + Postgres|
 |  > 50 pkts in 1 s = flood      |        |        |                                 |
 |  adds IP to nftables  ----+    |        |        v                                 |
 |  live stats on :8096      |    |        | webapp/dashboard   http://127.0.0.1:8080 |
 |                           v    |        |                                          |
 | Linux kernel (nftables)        | flood  | attacker/flood.py  terminal attacker     |
 |  drops the attacker  <---------+--------+ attacker/attack_console.py  :8095        |
 +--------------------------------+        | attacker/attack_tests.py   crypto attacks|
                                           +------------------------------------------+
```

There are two separate flows:

- **Normal flow:** Pi `node.py` → laptop `hop.py` → laptop `server.py` → dashboard.
- **Attack flow:** laptop `flood.py` → Pi port 5683 → `guard.py` notices → kernel blocks.

The flood block covers only port 5683 from the attacker's IP, so the truck keeps reporting during an attack.

---

## 3. Where everything is

| Place | Path | Notes |
|---|---|---|
| Laptop | `Desktop\FYP SOFTWARE SIDE` | Main copy. Has the keys (`keys/`, never uploaded) |
| GitHub | https://github.com/Riyan-420/FYP-SOFTWARE-SIDE | Public. Same code, no keys |
| Pi | `~/Desktop/FYP-SOFTWARE-SIDE` | A clone of GitHub. Both Pi services run from here |

### Folder map

```
FYP SOFTWARE SIDE/
  README.md                       front page on GitHub
  FYP-SOFTWARE-SIDE.code-workspace   open this in VS Code
  .vscode/tasks.json              one-click tasks (DEMO 1/2/3, sync, tests)
  common/edhoc_creds.py           identities + keys for EDHOC (shared by Pi and server)
  pi/                             RUNS ON THE PI
    node.py                       truck node: builds + encrypts + sends readings
    guard.py                      flood guard: detect, block with nftables, live stats
    run_guard_in_terminal.sh      run guard.py in front of you (stops/starts the service)
    show_node_log.sh              live log of node.py
    install.sh                    one-time Pi setup (venv, services, desktop icons)
    systemd/  desktop/            service + launcher templates
  server/                         RUNS ON THE LAPTOP
    server.py                     EDHOC + OSCORE server, checks, SQLite + PostgreSQL, serves dashboard
    hop.py                        untrusted relay + tamper/replay buttons
  attacker/                       RUNS ON THE LAPTOP (own devices only)
    flood.py                      terminal attacker (the only attack code)
    attack_console.py             web attack console (imports flood.py)
    attack_tests.py               5 crypto attacks, prints PASS/FAIL
  webapp/
    dashboard/index.html          truck dashboard (level 3)
    attack-console/index.html     animated attacker-vs-Pi page (level 2)
  scripts/                        double-click launchers for Windows
  docs/                           this guide, demo script, results, screenshots
  keys/  data/  .venv/            local only, not on GitHub
```

---

## 4. What each program does

### `pi/node.py`: the truck node (Pi)

- Runs as the **`mehfooz-node`** service, which starts when the Pi boots.
- Every 5 s it builds a reading: compartment A/B temperature, humidity, door, GPS and the Pi CPU temperature. **Only the CPU temperature is real for now**; the rest is simulated until the sensors are fitted, and each reading is marked `"simulated": true`.
- It sends the reading as a CoAP POST to `coap://<laptop>/log`. The first request runs the **EDHOC handshake** (method 3, cipher suite 2: AES-CCM-16-64-128, SHA-256, P-256). Later requests reuse the **OSCORE** session.
- It starts a new handshake every 120 readings (fresh keys), and also after a 4.01 error or any failure.
- It refuses to start if the OSCORE libraries are missing. Without them aiocoap would quietly send plaintext; we hit exactly that bug, and the server rejected the plaintext.
- Log file: `data/node.log`. Each line looks like `#245  180 B plain  A=3.79C ...  -> 2.04 Changed stored (56 ms)`.

### `pi/guard.py`: the flood guard (Pi)

- Runs as the **`mehfooz-guard`** service. It uses only the Python standard library plus the `nft` command.
- When it starts, it builds its own firewall table:
  ```
  table inet mehfooz_guard {
    set blocked { type ipv4_addr; flags timeout; }
    chain input { type filter hook input priority -10;
      ip saddr @blocked udp dport 5683 counter drop }
  }
  ```
- The detection rule is in `check_flood()`:
  - **A.** add this packet's time to the queue for its source IP;
  - **B.** drop times older than 1 s;
  - **C.** if more than 50 are left, it's a flood;
  - **D.** `sudo nft add element inet mehfooz_guard blocked { IP timeout 30s }`.
- After that the **kernel** drops the attacker's packets to 5683. Python never sees them, so the Pi's CPU stays low. The kernel's own drop counter is read and shown. After 30 s nftables removes the IP by itself.
- Raw terminal log:
  - `RX` lines (every packet while traffic is slow, then 1 in 500);
  - `!!! FLOOD`;
  - `>>> sudo nft ...` (the exact command and how long it took);
  - a `STAT` line every second (reached the guard / kernel dropped / CPU / who is blocked);
  - `<<<` when the block ends.
- Live stats for the web page: `http://<pi>:8096/events`. Its own source code: `http://<pi>:8096/code`.

### `server/server.py`: the server (laptop)

- **EDHOC responder** and **OSCORE server** on `127.0.0.1:5684`. Only the truck's credential (key id `0a`, `truck-01`) is accepted.
- For every request it does one of two things:
  - **accepts** it: decrypts it, checks it, stores it in `data/readings.db` (and, when `DATABASE_URL` is set, in PostgreSQL with a random salt and its OSCORE key id + sequence number, which chain-core seals on the blockchain in Merkle batches) and answers `2.04`;
  - **rejects** it: answers `4.01` and adds 1 to a counter: `tampered`, `replayed`, `unprotected`, `no_session`, `edhoc_failed`.
- Serves the dashboard and `/api/state` on `http://127.0.0.1:8080`.

### `server/hop.py`: the untrusted network (laptop)

- A UDP relay. It listens on `0.0.0.0:5683` (the Pi sends here) and forwards to `127.0.0.1:5684`. **It has no keys.**
- It decodes only what any router could see: CoAP type and code, message ID, token, OSCORE key id and sequence number, and sizes. The reading itself is ciphertext.
- Attacker buttons (used by the dashboard): `/tamper`, `/replay`, `/replay_old`.
- It also has a simple flood alert. State: `http://127.0.0.1:8081/state`.

### `attacker/flood.py`: the terminal attacker (laptop)

- Sends **real UDP packets** to the Pi's port 5683. It refuses any address that is not a private LAN address, caps the rate at 5000 packets/s and each run at 60 s.
- `make_packet()` builds each packet by hand:
  - `44` = CoAP version 1, confirmable, 4-byte token;
  - `02` = POST;
  - 2-byte message ID, then the 4-byte token;
  - `B3 'cmd'` = Uri-Path option;
  - `FF` = payload marker, then 24 bytes of junk.
  - `udp_flood` mode starts with `EE` instead, which is not CoAP at all.
- Prints `TX` lines and a `STAT` line every second.

### `attacker/attack_console.py`: the web attack console (laptop)

- **Imports `make_packet()` and `send()` from `flood.py`**, so the web page and the terminal run the same attack code.
- Serves `webapp/attack-console` on `http://127.0.0.1:8095` and streams the laptop's numbers.

### `attacker/attack_tests.py`: the crypto attacks (laptop)

It runs five attacks through the hop and checks that the server's counters move:

| # | Attack | Expected result |
|---|---|---|
| 1 | flip 1 bit of a request | rejected by the tag check |
| 2 | replay a request with a new message ID | rejected by the replay window |
| 3 | send an unencrypted POST | 4.01 "OSCORE required" |
| 4 | a rogue node with a valid-looking key that is not allowed | EDHOC refused |
| 5 | replay a request captured before the node re-keyed | no session, rejected |

Result: **5/5**.

---

## 5. Commands: what to type and what you will see

All laptop commands are run from the repo folder (`cd "$HOME\Desktop\FYP SOFTWARE SIDE"`).

### Laptop

| Command | What it does | What you see |
|---|---|---|
| `.venv\Scripts\python server\server.py` | starts the server and the dashboard | `CoAP+OSCORE on 127.0.0.1:5684, dashboard on http://127.0.0.1:8080`, then `edhoc: handshake OK with truck-01` |
| `.venv\Scripts\python server\hop.py` | starts the untrusted relay | `hop listening on 0.0.0.0:5683 -> server 127.0.0.1:5684`; the packets it sees are listed on the dashboard's hop panel |
| `.venv\Scripts\python attacker\flood.py --mode single` | sends 1 CoAP packet to the Pi | one `TX` line with the bytes |
| `.venv\Scripts\python attacker\flood.py --mode low_rate --seconds 5` | 10 packets/s, under the limit | every packet printed; the Pi does **not** block |
| `.venv\Scripts\python attacker\flood.py --mode coap_flood --rate 2000 --seconds 10` | CoAP flood | `TX` samples and `STAT sent 2000 pkt/s`; the Pi blocks within about 30 ms |
| `.venv\Scripts\python attacker\flood.py --mode udp_flood --rate 3000 --seconds 6` | non-CoAP junk flood | same, but the Pi shows `not CoAP (version 3)` |
| `.venv\Scripts\python attacker\attack_console.py` | the animated web console | open http://127.0.0.1:8095 |
| `.venv\Scripts\python attacker\attack_tests.py` | the 5 crypto attacks (server, hop and Pi node must be running) | `PASS ...` ×5, `5/5 attacks rejected as expected` |
| `ssh mehfooz-node` | log in to the Pi (key login, no password) | a Pi shell |
| `powershell -File scripts\sync_pi.ps1` | push to GitHub, then the Pi pulls and restarts | the Pi prints the same commit id as the laptop |

### Pi (in a terminal on the Pi, or after `ssh mehfooz-node`)

| Command | What it does |
|---|---|
| `cd ~/Desktop/FYP-SOFTWARE-SIDE` | go to the project |
| `pi/run_guard_in_terminal.sh` | run the flood guard **in front of you** (Ctrl+C stops it and the background service starts again) |
| `pi/show_node_log.sh` | watch the truck node send encrypted readings |
| `systemctl --user status mehfooz-node mehfooz-guard` | are both services running? |
| `systemctl --user restart mehfooz-node` | restart the truck node (it does a new EDHOC handshake) |
| `sudo nft list table inet mehfooz_guard` | see the firewall: who is blocked and the drop counter |
| `git pull` | get the newest code from GitHub |
| `bash pi/install.sh` | redo the one-time setup |

### One-click versions

- **VS Code** (*Terminal > Run Task*):
  - `DEMO 1: raw terminal`
  - `DEMO 2: attack console`
  - `DEMO 3: web app`
  - `Laptop: crypto attack tests`
  - `Pi: truck node live log`
  - `Sync: push to GitHub and update the Pi`
- **Windows double-click:** `scripts\DEMO 1 - raw terminal.cmd`, `DEMO 2 - attack console.cmd`, `DEMO 3 - web app.cmd`.
- **Pi desktop icons:**
  - *1 Flood guard - live terminal*
  - *2 Truck node - live log*
  - *3 Open project in VS Code*

---

## 6. Demo level 1: raw code in the terminal

This level is for showing that the code itself runs.

1. Open `FYP-SOFTWARE-SIDE.code-workspace` in VS Code. The first time, click **Trust**, or the tasks stay disabled.
2. Show `pi/guard.py → check_flood()` and `attacker/flood.py → make_packet()`.
3. Start **DEMO 1**: a split terminal opens with the **Pi guard** (over SSH) on the left and the **laptop attacker** on the right.
4. On the laptop side, run `single`, then `low_rate`, then `coap_flood`.

On the Pi side you'll see this (real capture):

```
[01:14:13.410] RX 192.168.1.101:58686  37 B  CoAP mid=19     window  20/50
[01:14:13.472] !!! FLOOD from 192.168.1.101: 51 packets arrived within 5 ms > limit 50 per 1.0 s
[01:14:13.472] >>> sudo nft add element inet mehfooz_guard blocked { 192.168.1.101 timeout 30s }   (60.3 ms, ok)
[01:14:13.472] >>> kernel now drops 192.168.1.101 -> udp/5683 before it reaches this program
[01:14:15.728] STAT reached guard      0/s   kernel dropped   1962/s (total 4495)   cpu    5%   blocked: 192.168.1.101 (28 s left)
```

What it means: after the block, **0 packets/s reach our program, about 1960/s are dropped by the kernel, and the CPU sits around 5%**.

---

## 7. Demo level 2: the animated attack console

Start it with **DEMO 2**, then open **http://127.0.0.1:8095**.

| Area | What it shows | Where the data comes from |
|---|---|---|
| **Left: laptop attacker** | attack picker (CoAP flood, UDP flood, low-rate, single), rate and time sliders, LAUNCH/STOP, packets sent per second and in total, the bytes of the packet leaving the laptop with each field coloured, the live source of `flood.py` | `attack_console.py` on the laptop, `/api/events` |
| **Right: Pi guard** | firewall banner (OPEN / KERNEL DROP ACTIVE with a countdown), packets reaching the guard per second, kernel drops per second and in total, Pi CPU and temperature, a bar for the 1 s window against the limit of 50, the bytes the Pi received, the live source of `guard.py` with lines A-D lighting up | **straight from the Pi**: `http://<pi>:8096/events`, not through the laptop |
| **Middle: animation** | packets flying from laptop to Pi; once blocked they hit the nftables wall. Teal tags going back are real truck readings the server accepted | dot rate = the laptop's measured send rate (1 dot = N packets); whether a dot is dropped follows the **Pi's own** drop/receive numbers |
| **5-step strip** | arrive → count → over the limit → nft rule → kernel drop, lit live | the Pi's numbers |
| **60 s chart** | red = sent/s, teal = reached the Pi's program/s, amber = kernel dropped/s, with markers for START / BLOCK / UNBLOCK | both streams |
| **Report** | per attack: sent, reached the guard, dropped by the kernel, lost on Wi-Fi, time to block | Pi counters before vs after. Cross-checked by a separate script: an exact match |

The motion is slowed down so you can follow it, but **every number is measured**. Code: `webapp/attack-console/index.html` (plain HTML, CSS and JavaScript, no libraries) and `attacker/attack_console.py`.

---

## 8. Demo level 3: the truck dashboard (web app)

Start it with **DEMO 3** (server and hop), then open **http://127.0.0.1:8080**.

- **Compartment A/B temperature, humidity, door, GPS, Pi CPU**: decrypted at the server from the Pi's real encrypted packets. The sensor values are simulated for now.
- **Temperature chart**: the last 60 readings.
- **Server · OSCORE checks**: the counters for accepted / tampered / replayed / unprotected / handshakes.
- **What the untrusted hop sees**: headers, key id, sequence number and ciphertext only. This is the proof that the network can't read the data.
- **Attack demo · hop turns malicious**: the tamper and replay buttons. Press one: the server counter goes up and the readings keep flowing.
- **Alerts and security events** feed.

Code: `webapp/dashboard/index.html` reads `server.py /api/state` (port 8080) and `hop.py /state` (port 8081) every second.

---

## 9. Ports cheat sheet

| Port | Machine | Who | What |
|---|---|---|---|
| UDP 5683 | laptop | `hop.py` | the Pi sends its encrypted readings here |
| UDP 5684 | laptop (local only) | `server.py` | CoAP + OSCORE server |
| TCP 8080 | laptop | `server.py` | dashboard + `/api/state` |
| TCP 8081 | laptop | `hop.py` | hop state + attack buttons |
| TCP 8095 | laptop | `attack_console.py` | animated attack console |
| UDP 5683 | Pi | `guard.py` | the port we flood and defend |
| TCP 8096 | Pi | `guard.py` | live guard stats + source |

---

## 10. Working on the code as a team

1. **Get the code:** `git clone https://github.com/Riyan-420/FYP-SOFTWARE-SIDE.git`
2. **Laptop setup:** `powershell -ExecutionPolicy Bypass -File scripts\setup_laptop.ps1` (Python 3.11).
3. **Keys are not on GitHub.** You need `keys/edhoc/` from the main laptop: ask for it privately and never commit it. Without keys you can still read all the code and run the flood demo; the encrypted readings need the keys.
4. **Changing code:** edit on the laptop → commit → run the *Sync* task. GitHub and the Pi then match the laptop.
5. **Check they match:** `git log -1 --oneline` should print the same id on the laptop and on the Pi.

---

## 11. If something does not work

| Problem | Fix |
|---|---|
| `ssh mehfooz-node` hangs | the Pi isn't on the same Wi-Fi or hasn't booted; wait 1 min, or check its IP |
| Dashboard shows no new readings | start `server.py` + `hop.py`; check `pi/node.env` has the laptop's IP (`HOP=...`), then `systemctl --user restart mehfooz-node` |
| Node log shows `4.01 ... OSCORE required` again and again | the OSCORE libraries are missing on the Pi: `.venv/bin/pip install -r pi/requirements-pi.txt` |
| Attack console right side empty | the guard isn't running: `systemctl --user start mehfooz-guard`, or run it in a terminal |
| `run_guard_in_terminal.sh` says the address is in use | the service is still running; the script stops it, so just run the script again |
| VS Code tasks are greyed out | click **Trust** on the Restricted Mode banner |
| VS Code on the Pi opens a blank window | start it with `code --ozone-platform=wayland` (the desktop icon already does) |
| Attacker says `refusing target` | it only attacks private LAN addresses, on purpose |

---

## 12. Measured results (home Wi-Fi)

**Encrypted readings**

- About 204 bytes per packet.
- 32-139 ms round trip.
- 5/5 crypto attacks rejected.

**Flood guard**

| Attack | Sent | Reached the guard | Kernel dropped | Time to block |
|---|---|---|---|---|
| CoAP 2000/s, 15 s | 29,996 | 161 | 29,818 (99.4%) | 29 ms + 43 ms |
| CoAP 2000/s, 15 s | 29,997 | 162 | 29,604 (98.7%) | 27 ms + 48 ms |
| UDP 3000/s, 6 s | 17,993 | 199 | 17,526 (97.4%) | 26 ms + 51 ms |
| Low-rate 10/s | 59 | 59 | 0 | not blocked: under the rule |

---

## 13. Honest limits, and what comes next

**Limits to say out loud:**

- The sensor values are simulated until the hardware arrives.
- The flood rule is a fixed rate, so a slow attack gets under it. That is exactly why the **ML detector** is next.
- The demo doesn't fake source IP addresses.
- The hop runs on the laptop, because we use only one Pi. Proposed on 9 Dec: the hop on its own laptop, separate from the server.
- Attack only our own devices on our own network.

**Next:**

1. Cipher comparison on the Pi: AES-CCM vs ChaCha20-Poly1305 vs Ascon (Req 1).
2. ML intrusion detector at the hop (Req 2), in progress on branch `req2-ml-detector`.
3. Tamper-evident blockchain log of readings (Req 3): done, in `blockchain/chain-core`. Next: the QR phone app for hand-overs.
4. Real sensors on ESP32 zone nodes, and Li-ion power for the truck (see below).

### Planned truck hardware (9 Dec 2026, not built yet)

Full note: `project-plan/hardware/DESIGN_UPDATES.md`. The main plan of the project: `project-plan/README.md`.

| What | Plan | Status |
|---|---|---|
| Coolers | The Peltier coolers run only on a demo button, to show a 2 to 3 °C drop | Decided |
| 12 V power | Li-ion pack, off the wall: 3S3P, 9 high-drain 18650 cells, 9 to 12.6 V, 3S 40 A BMS, 15 A main fuse, 12.6 V charger. Powers the coolers, fans, and the ESP32s through a buck converter set to 5.0 V | Li-ion decided, pack details proposed |
| Pi power | Its own 10,000 mAh power banks (2, swapped in turn). A swap reboots the Pi (open: accept it, or use a pass-through bank) | Decided |
| Zone nodes | One ESP32 (Wi-Fi + Bluetooth) per cargo zone reads that zone's DS18B20 probes, DHT22 and door switch and feeds the Pi | Decided |
| Coolers switched by | The Z1 and Z2 ESP32s, next to each cooler's heatsink probe | Proposed |
| ESP32 to Pi link | Wi-Fi, or wired serial over the 6-core zone cable | Open |
| Hop | Its own laptop, separate from the server; the Wi-Fi router is the network in between | Proposed |

Nothing in the code changes yet: `pi/node.py` still sends simulated sensor values until the ESP32s are wired.

---

## 14. Glossary

| Term | Meaning |
|---|---|
| **CoAP** | a lightweight "HTTP for tiny devices" that runs over UDP |
| **OSCORE** | encrypts and authenticates each CoAP message end to end, so the hops in between can't read or change it |
| **EDHOC** | a small key exchange that gives both sides fresh OSCORE keys without a shared password |
| **AES-CCM-16-64-128** | the cipher: AES with a 128-bit key and an 8-byte authentication tag |
| **Replay window** | the server remembers sequence numbers, so an old packet sent again is rejected |
| **nftables** | the Linux kernel firewall; our guard adds attacker IPs to its block set |
| **Hop** | the untrusted network between the truck and the server |
| **SSE** | Server-Sent Events, the live stream the web pages read |
