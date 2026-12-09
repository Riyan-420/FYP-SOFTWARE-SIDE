"""Mehfooz Cargo testbed: IoT truck node (part 1 of the architecture slide). Runs on the Pi 4.

Every INTERVAL seconds: build one reading, encrypt it with OSCORE (RFC 8613), POST it over CoAP/UDP
to the hop. The hop cannot read it; only the server holds the matching key.

Sensor values are SIMULATED until the SHT31 / NEO-6M / reed switch arrive (marked "simulated": true).
The Pi's own CPU temperature is a real reading.

Run on the Pi:  .venv/bin/python pi/node.py --hop <laptop IP>   (normally the systemd service mehfooz-node)
"""
import argparse
import asyncio
import collections
import json
import math
import os
import random
import sys
import time

import aiocoap
import aiocoap.defaults

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))  # shared code
import edhoc_creds

HERE = os.path.dirname(os.path.abspath(__file__))
# Rough truck route Islamabad -> Rawalpindi (illustrative points, simulated GPS)
ROUTE = [(33.6844, 73.0479), (33.6600, 73.0700), (33.6300, 73.0650), (33.6007, 73.0679)]


def cpu_temp():
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as f:
            return round(int(f.read()) / 1000, 1)
    except OSError:
        return None


def simulated_reading(seq, t0):
    t = time.time() - t0
    a = 5.0 + 1.2 * math.sin(t / 90) + random.gauss(0, 0.15)   # compartment A, aims 2-8 C
    b = 4.0 + 0.9 * math.sin(t / 70 + 1) + random.gauss(0, 0.15)
    leg = (t / 600) % (len(ROUTE) - 1)
    i, f = int(leg), leg - int(leg)
    lat = ROUTE[i][0] + (ROUTE[i + 1][0] - ROUTE[i][0]) * f
    lon = ROUTE[i][1] + (ROUTE[i + 1][1] - ROUTE[i][1]) * f
    return {
        "node": "truck-01", "seq": seq, "ts": round(time.time(), 1), "simulated": True,
        "temp_a_c": round(a, 2), "temp_b_c": round(b, 2),
        "humidity_pct": round(55 + random.gauss(0, 1.5), 1),
        "door_open": random.random() < 0.03,
        "lat": round(lat, 5), "lon": round(lon, 5),
        "pi_cpu_c": cpu_temp(),   # real
    }


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hop", default="192.168.1.101", help="hop IP (the laptop)")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--rekey-every", type=int, default=120, help="new EDHOC handshake every N logs (forward secrecy)")
    # Req2 lab flags, all off by default (then the node behaves exactly as before)
    ap.add_argument("--jitter", type=float, default=0.0, help="lab: random +-fraction on each wait, e.g. 0.2")
    ap.add_argument("--buffer", action="store_true", help="lab: keep unsent readings, send them on reconnect")
    ap.add_argument("--outage-every", type=float, default=0.0, help="lab: simulate a network outage every N seconds")
    ap.add_argument("--outage-s", type=float, default=60.0, help="lab: length of each simulated outage")
    ap.add_argument("--seed", type=int, help="lab: random seed for jitter and simulated values")
    args = ap.parse_args()
    if args.seed is not None:
        random.seed(args.seed)

    missing = aiocoap.defaults.oscore_missing_modules()
    if missing:   # aiocoap would silently send unprotected requests: refuse instead
        raise SystemExit(f"OSCORE/EDHOC support missing ({', '.join(missing)}): pip install -r pi/requirements-pi.txt")

    ctx = await aiocoap.Context.create_client_context()
    uri = f"coap://{args.hop}/log"
    # EDHOC handshake on the first request gives fresh OSCORE keys for this session
    creds = edhoc_creds.own("node", "server")
    ctx.client_credentials[f"coap://{args.hop}/*"] = creds

    seq, t0 = 0, time.time()
    print(f"truck node -> {uri} every {args.interval}s (EDHOC method 3 + OSCORE, suite 2: AES-CCM-16-64-128)")

    async def send(reading):
        """Send one reading; True if the server stored it."""
        body = json.dumps(reading, separators=(",", ":")).encode()
        msg = aiocoap.Message(code=aiocoap.POST, uri=uri, payload=body, content_format=50)
        t = time.perf_counter()
        try:
            resp = await asyncio.wait_for(ctx.request(msg).response, 15)
            ms = (time.perf_counter() - t) * 1000
            print(f"#{reading['seq']:<5} {len(body)} B plain  A={reading['temp_a_c']:5.2f}C B={reading['temp_b_c']:5.2f}C "
                  f"cpu={reading['pi_cpu_c']}C  -> {resp.code} {resp.payload.decode(errors='replace')} ({ms:.0f} ms)")
            if resp.code == aiocoap.UNAUTHORIZED:
                creds.rekey()   # server lost or dropped our session (e.g. restart): handshake again
                print(f"#{reading['seq']:<5} server has no session for us: next log starts a fresh EDHOC handshake")
            return resp.code == aiocoap.CHANGED
        except Exception as e:
            creds.rekey()
            print(f"#{reading['seq']:<5} send failed: {type(e).__name__}: {e} (will handshake again)")
            return False

    backlog = collections.deque(maxlen=500)      # lab --buffer only
    next_outage = t0 + args.outage_every if args.outage_every else None
    outage_until, offline = 0.0, False
    while True:
        seq += 1
        if seq > 1 and (seq - 1) % args.rekey_every == 0:
            creds.rekey()
            print(f"#{seq:<5} rekey: next log starts a fresh EDHOC handshake")
        reading = simulated_reading(seq, t0)
        now = time.time()
        if next_outage and now >= next_outage:
            outage_until, next_outage = now + args.outage_s, next_outage + args.outage_every
            print(f"#{seq:<5} lab: simulated outage for {args.outage_s:g} s")
        if now < outage_until:
            offline = True
            if args.buffer:
                backlog.append(reading)
        else:
            if offline:
                offline = False
                creds.rekey()   # same as after a real failure: fresh handshake on reconnect
                print(f"#{seq:<5} lab: back online, fresh handshake, {len(backlog)} buffered readings")
            backlog.append(reading)
            while backlog:
                if not await send(backlog[0]):
                    if not args.buffer:
                        backlog.clear()
                    break
                backlog.popleft()
        wait = args.interval * (1 + random.uniform(-args.jitter, args.jitter)) if args.jitter else args.interval
        await asyncio.sleep(wait)

if __name__ == "__main__":
    asyncio.run(main())
