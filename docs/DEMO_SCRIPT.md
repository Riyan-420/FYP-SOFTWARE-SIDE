# Demo script (about 10 minutes)

Before you start: the Pi is on and on the same Wi-Fi as the laptop (`ssh mehfooz-node` works). The Pi starts its two services `mehfooz-node` and `mehfooz-guard` at boot.

## Level 1: raw code in the terminal (3 min)

1. Open the project in VS Code on the laptop (`FYP-SOFTWARE-SIDE.code-workspace`). Show the folder tree: `pi/`, `server/`, `attacker/`, `webapp/`, `common/`.
2. Open `pi/guard.py` and point at `check_flood()` (lines A to D): count the packet, forget anything older than 1 s, compare with the limit, then the `nft add element` call.
3. *Terminal > Run Task > DEMO 1*. Two terminals open side by side:
   - **Pi**: `guard.py` runs over SSH and prints its rule.
   - **Laptop**: the attacker prompt.
4. Laptop: `.venv\Scripts\python attacker\flood.py --mode single`
   The Pi prints one `RX` line: the source port, 37 bytes, the CoAP message ID, `window 1/50`.
5. Laptop: `.venv\Scripts\python attacker\flood.py --mode low_rate --seconds 5`
   The Pi prints every packet; the window count stays around 10/50, so nothing is blocked.
6. Laptop: `.venv\Scripts\python attacker\flood.py --mode coap_flood --rate 2000 --seconds 10`
   - Laptop: `TX` lines plus a `STAT sent 2000 pkt/s` line every second.
   - Pi: a few `RX` lines, then `!!! FLOOD from ...: 51 packets in ~27 ms`, the exact `sudo nft add element ...` command and how long it took, then `STAT reached guard 0/s, kernel dropped ~2000/s` every second.
   - After 30 s: `<<< ... removed from the block set (nftables timeout)`.
7. Optional, on the Pi screen: double-click *1 Flood guard - live terminal* on the desktop to show the same output on the Pi itself.

## Level 2: attack console (3 min)

1. *DEMO 2* task, then http://127.0.0.1:8095.
2. Left = laptop, right = the Pi (its numbers come straight from the Pi on port 8096). The code panels show the real source of `attacker/flood.py` and `pi/guard.py`, with real line numbers.
3. LAUNCH a CoAP flood. Show the firewall banner, the dots stopping at the nftables wall, the 5-step strip and the report (sent = reached + dropped + lost on Wi-Fi).
4. Run *Low-rate*: not blocked. Explain why an ML detector is next.

## Level 3: the web app (3 min)

1. *DEMO 3* task (server + hop), then http://127.0.0.1:8080.
2. Live readings from the Pi, decrypted at the server (the sensor values are simulated, the Pi CPU temperature is real).
3. *What the untrusted hop sees*: headers, key id, sequence number, ciphertext only.
4. Attack buttons: tamper and replay. The server counters go up and the readings keep flowing.
5. Terminal: *Laptop: crypto attack tests* task: 5/5 PASS.

## Questions you might get

- *Why does the laptop flood not knock out the Pi's own reporting?* The kernel rule only drops packets from that IP to port 5683. The node's readings go out to the laptop and the replies come back to a different port.
- *Why do about 160 flood packets still get through?* About 50 arrive before the limit is reached, and the rest arrive during the roughly 50 ms that the `sudo nft` call takes.
- *What about a spoofed source address?* Not covered: per-IP blocking would need to become per-port rate limiting.
