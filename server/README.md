# Server side (laptop)

| File | What it does |
|---|---|
| `server.py` | EDHOC responder + OSCORE server on 127.0.0.1:5684 (aiocoap + lakers). Only `truck-01`'s credential is allowed. It decrypts and checks every reading, counts tampered / replayed / unprotected / handshakes, stores good readings in `data/readings.db` (plus PostgreSQL table `readings` with a random salt and the OSCORE key id + sequence number when `DATABASE_URL` is set, for blockchain sealing) and serves the web app on http://127.0.0.1:8080 |
| `hop.py` | Untrusted network in the middle: a UDP relay on 0.0.0.0:5683 with no key. It parses only what OSCORE leaves visible, has tamper/replay buttons for the demo and a simple flood rule. Status on http://127.0.0.1:8081 |

Run both from the repo root: `.venv\Scripts\python server\server.py` and `.venv\Scripts\python server\hop.py`
