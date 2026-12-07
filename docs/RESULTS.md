# Measured results

Home Wi-Fi, Raspberry Pi 4 (Raspberry Pi OS 64-bit, Python 3.13), Windows laptop (Python 3.11).

## Encryption (7 Dec 2026)

- Reading: 176-179 B of JSON before encryption, about 204 B per UDP datagram: one datagram per reading.
- Round trip Pi > server > Pi: 32-139 ms.
- `attacker/attack_tests.py`: **5/5 rejected**: 1-bit tamper (tag check), replay with a new message ID (replay window), unencrypted POST (4.01), rogue node with an unknown key (EDHOC refused), replay after the node re-keyed (no session).

## Flood guard (8 Dec 2026)

| Attack | Sent | Reached guard.py | Dropped by Pi kernel | Lost on Wi-Fi | Blocked |
|---|---|---|---|---|---|
| CoAP flood 2000/s, 15 s | 29,997 | 162 | 29,604 (98.7%) | 231 | limit hit in 27 ms, nft rule 48 ms |
| CoAP flood 2000/s, 15 s | 29,996 | 161 | 29,818 (99.4%) | 17 | limit hit in 29 ms, nft rule 43 ms |
| UDP flood 3000/s, 6 s | 17,993 | 199 | 17,526 (97.4%) | 268 | limit hit in 26 ms, nft rule 51 ms |
| Low-rate 10/s, 6 s | 59 | 59 | 0 | 0 | no: under the rule |

Cross-check: a separate script read the Pi's counters before and after each run, and they matched the attack console's report exactly. The truck node kept delivering readings to the server during every block.

## aiocoap 0.4.17 bugs worked around

1. Client: the EDHOC session was never reused (a new handshake on every request). `common/edhoc_creds.py` caches it.
2. `EdhocResponderContext` has no `echo_recovery`, so a replay crashed with 5.00 instead of being rejected. Patched in `server.py`.
3. The server kept every EDHOC session (about 47 ids only). Old sessions of a node are now dropped on a new handshake.
4. After a server restart the node held a dead session. The node now re-keys after a 4.01 or any error.
