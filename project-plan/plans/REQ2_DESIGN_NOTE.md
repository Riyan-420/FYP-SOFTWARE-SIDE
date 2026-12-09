# Req2 design note: ML attack detector at the hop

Mehfooz Cargo, SRS gap list task 7. Draft 1, 9 Dec 2026. Fixed before any campaign data is recorded. The full reasoning is in `00_Req2_Plan.md`.

> **Update 9 Dec 2026 (hardware design change).** Zone sensors move to ESP32 boards that feed the Pi; the Pi still sends every reading through the hop, so the hop's features do not change. Proposed: the hop gets its own laptop, separate from the server, with the router as the network. Open: on a Windows hop laptop tcpdump is not available, so capture needs a Windows tool (for example tshark with Npcap, not tested) or a Linux hop. Work in progress is on branch `req2-ml-detector`. Full note: `project-plan/hardware/DESIGN_UPDATES.md` in the code repo.

## 1. The question

Proposal objective O3: train a light detector at the hop, using only what OSCORE leaves visible. Report precision, recall, F1, false alarms, time on the device, and how much we lose compared with features from the decrypted data.

Why we need it: the Pi's flood rule blocks a sender after 50 packets in 1 second. A 10 packets per second attack passes under it (`flood.py --mode low_rate`, measured 8 Dec). A fixed rule also knows nothing about replays, drops or scans.

## 2. Where it runs

At the hop, on a laptop. The hop sees all normal traffic between the truck and the server, but holds no keys. The Pi guard can't host it, because no normal traffic ever reaches the guard's port.

The Pi 4 runs our lab truck node (the source of all real traffic) and times the final model, so we can say what it would cost on a small device.

## 3. Pipeline

1. **Truck node** (Pi): one encrypted reading every few seconds, with lab flags for jitter, outages, buffering and frequent re-keys.
2. **Hop** (laptop): forwards packets and writes one line per packet. The line holds headers only: size, CoAP type and code, message ID, token, option list, OSCORE sequence number and key ID. Never payload bytes.
3. **Server** (same laptop): decrypts and checks every reading, and writes one line per verdict (accepted, tampered, replayed, no session, and so on). Used only for the "full data" comparison.
4. **Capture** (`tcpdump` on the Mac today; on the hop machine once the hop gets its own laptop, see the 9 Dec update): headers only, lab subnet only. Needed to see port scans, which never reach the hop's CoAP port.
5. **Windows:** packet lines become windows of 5, 10 or 30 seconds, moved every second.
6. **Features:** one shared module for training and for live use.
7. **Detectors:** rules, then the chosen model. An alert goes to the dashboard.

## 4. Attack classes (6)

| Class | Variants | Comes from |
|---|---|---|
| Flooding | fast, low rate, pulsing, random timing, look-alike packets, several senders | attacker laptop |
| Replay | same session, older session | hop |
| Tampering | one flipped bit in the encrypted part | hop |
| Spoofing / rogue node | plain requests, unknown EDHOC key | attacker laptop |
| Drop / delay | drop with probability p, delay by d ms | hop |
| Scanning | fast and slow TCP and UDP port scans, CoAP probes | attacker laptop |

Out of scope, named as limits: GPS spoofing, jamming, sensor tampering, magnet tricks on the door switch.

## 5. Normal traffic

Steady 5 s; other intervals (10, 30, 60 s); jitter of ±20%; frequent re-keys; outage then reconnect (with and without a buffer); server restart. The real truck logs every 1 to 30 minutes, so lab seconds compress time. That is a stated limit.

## 6. Features

- **Traffic only:** packet and byte rates, the peak second, distinct senders, new senders, gaps between packets, sizes, the share of each CoAP type, packets that are not CoAP, packets without OSCORE, error replies, retransmissions, requests with no reply, round-trip times, repeated (key ID, sequence number) pairs, sequence gaps, new key IDs. With the capture: distinct ports, TCP SYNs, ICMP, and packets to ports other than 5683.
- **Full data (comparison only):** the server's verdict counts, gaps in the reading's own sequence number, delay between the reading's timestamp and its arrival, and plaintext length.
- **Never features:** IP addresses, ports, timestamps, message IDs, tokens, key IDs. A model that learns those memorises our lab.

## 7. Detectors

- **Baseline, no ML:** tuned thresholds plus CUSUM on per-second counts, a replay rule (the same key ID and sequence number with a new message ID), and a range check.
- **Random forest and LightGBM:** each trained twice, on traffic-only and on full-data features.
- **Isolation forest:** trained on normal traffic only, tested offline with one attack class held out at a time. It goes live only if it catches what the others miss.

**Winner rule:**
1. Only models under 1% false alarms on normal validation windows qualify.
2. Among those, the best macro-F1 on validation wins.
3. Within 0.01, the faster one on the Pi wins.
4. If no model beats the baseline, the live detector runs rules only, and we say so.

## 8. Data and evaluation

- **Sessions:** at least 20 normal sessions of 30 minutes, and at least 10 sessions of 10 minutes per attack class. Every session gets its own folder and a row in `sessions.csv`.
- **Labels:**
  - a window fully inside an attack episode takes that class
  - a window fully outside every episode is normal
  - windows touching an episode, or the 15 s after it, are left out of scoring
- **Split:** by session, 60/20/20. Grouped cross-validation on the training part. Fixed seeds. The test split is used once, at the end.
- **Targets, fixed now:**
  - macro-F1 of at least 0.90 on held-out sessions
  - fewer than 1% of normal windows flagged
  - 95% of alerts within 10 s for floods and scans, and within 60 s for slow, pulsing and drop/delay attacks
- **Reported:**
  - per-class precision, recall and F1, macro-F1, the confusion matrix
  - false-alarm rate and detection latency
  - Pi time per window, CPU, memory and temperature
  - traffic-only against full-data scores
  - results per variant, so easy floods can't hide hard ones
- **Integrity scan before training:** no session in two splits, every class in every split, class balance, missing or constant features, attack episodes that really contain attack packets, clock offsets, dropped packets.

## 9. Limits we state up front

- Lab timing is compressed.
- The router is a shared room router, not an isolated lab.
- The hop is a laptop, not a second device. (Proposed 9 Dec: its own laptop, separate from the server.)
- Sensor values are simulated.
- Public datasets (CICIoT2023, CoAP_UAD) are benchmarks only, because their features and traffic differ from ours (no OSCORE).
- If ML doesn't beat the rules, we report that.
