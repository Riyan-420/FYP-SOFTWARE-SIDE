# Attacker side (laptop)

Use only against your own devices on your own network. The tools refuse public IP addresses, and cap floods at 5000 packets/s and 60 s.

| File | What it does |
|---|---|
| `flood.py` | Terminal attacker. Modes: `coap_flood`, `udp_flood`, `low_rate`, `single`. Prints the packets it sends and the rate every second. `make_packet()` and `send()` here are the only attack code |
| `attack_console.py` | Web version: imports `make_packet()` and `send()` from `flood.py`, serves `webapp/attack-console` on http://127.0.0.1:8095 |
| `attack_tests.py` | 5 crypto attacks through the hop (tamper, replay, plaintext, rogue node, old-session replay), printing PASS/FAIL. Needs server, hop and the Pi node running |
