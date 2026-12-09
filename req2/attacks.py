"""Req2 attack generators, run on the attacker device (Mac or Windows) against the HOP machine.

Our own devices only: private LAN IPv4 targets, at most 5000 packets/s, at most 60 s per episode.
Each episode writes one line to the attack log (class, variant, start, end, packets sent), which the
labeller uses after aligning clocks.

Classes and variants:
  flood   fast | udp | low_rate | pulsing | random_low | mimicry | multi
  scan    tcp_fast | tcp_slow | udp_fast | coap_probe
  spoof   plaintext | rogue          (needs aiocoap + lakers, like attacker/attack_tests.py)

One episode:   python -m req2.attacks --target 192.168.1.117 --cls flood --variant pulsing --seconds 60
A schedule:    python -m req2.attacks --target 192.168.1.117 --schedule req2/schedules/attacker_x.json
"""
import argparse
import ipaddress
import json
import os
import random
import socket
import sys
import time
from pathlib import Path

COAP_PORT = 5683
MAX_PPS, MAX_S = 5000, 60.0
DEFAULTS = {   # variant -> (packets/s, extra settings)
    "fast": 1000, "udp": 1000, "low_rate": 10, "pulsing": 500, "random_low": 10, "mimicry": 20, "multi": 32,
    "tcp_fast": 200, "tcp_slow": 1, "udp_fast": 200, "coap_probe": 2, "plaintext": 2, "rogue": 0.2,
}


def private_target(host):
    ip = socket.gethostbyname(host)
    a = ipaddress.ip_address(ip)
    last = int(ip.rsplit(".", 1)[1]) if a.version == 4 else 0
    if not (a.version == 4 and a.is_private and not a.is_loopback and not a.is_link_local and last not in (0, 255)):
        sys.exit(f"refusing target {host} = {ip}: only our own LAN devices (private IPv4)")
    return ip


# ---- packets ------------------------------------------------------------------------------
def coap_con_post(rng, path=b"cmd", payload_len=24):
    head = bytes([0x44, 0x02]) + rng.randrange(65536).to_bytes(2, "big") + rng.randbytes(4)
    return head + bytes([0xB0 | len(path)]) + path + b"\xff" + rng.randbytes(payload_len)


def mimicry(rng, kid=b"\x37"):
    """Looks like a real reading on the wire: CON 0.02, token 2 B, OSCORE option (flags, partial IV, kid),
    about 204 bytes. The ciphertext is random, so the server rejects it, but sizes and options match."""
    piv = rng.randrange(1, 4000).to_bytes(2, "big")
    osc = bytes([0x08 | len(piv)]) + piv + kid                  # k flag + n = len(piv)
    head = bytes([0x42, 0x02]) + rng.randrange(65536).to_bytes(2, "big") + rng.randbytes(2)
    opt = bytes([0x90 | len(osc)]) + osc                           # option 9, delta 9
    body = b"\xff" + rng.randbytes(204 - len(head) - len(opt) - 1)
    return head + opt + body


def coap_get_core(rng):
    head = bytes([0x44, 0x01]) + rng.randrange(65536).to_bytes(2, "big") + rng.randbytes(4)
    return head + bytes([0xBB]) + b".well-known" + bytes([0x04]) + b"core"   # Uri-Path .well-known / core


THERMAL = Path("/sys/class/thermal/thermal_zone0/temp")   # exists on the Pi (Linux) only
HOT_C = 75.0                                                # plan: the Pi has no fan, stop at 75 C


def too_hot():
    try:
        return int(THERMAL.read_text()) / 1000 >= HOT_C
    except (OSError, ValueError):
        return False


# ---- generators: each returns packets sent ------------------------------------------------
def paced(seconds, pps, fn, rng, jitter=False):
    """Call fn() pps times per second for `seconds`. random timing when jitter (Poisson arrivals)."""
    t0, n, nxt, check = time.perf_counter(), 0, 0.0, 1.0
    while True:
        now = time.perf_counter() - t0
        if now >= seconds:
            return n
        if now >= check:
            check += 1.0
            if too_hot():
                print(f"  stopped early: CPU at or above {HOT_C:g} C", flush=True)
                return n
        if now >= nxt:
            fn()
            n += 1
            nxt += rng.expovariate(pps) if jitter else 1.0 / pps
        else:
            time.sleep(min(0.002, nxt - now))


def flood(target, variant, seconds, pps, rng):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dst = (target, COAP_PORT)
    if variant in ("fast", "low_rate"):
        return paced(seconds, pps, lambda: s.sendto(coap_con_post(rng), dst), rng)
    if variant == "udp":
        return paced(seconds, pps, lambda: s.sendto(b"\xee" + rng.randbytes(199), dst), rng)
    if variant == "random_low":
        return paced(seconds, pps, lambda: s.sendto(coap_con_post(rng), dst), rng, jitter=True)
    if variant == "mimicry":
        return paced(seconds, pps, lambda: s.sendto(mimicry(rng), dst), rng, jitter=True)
    if variant == "pulsing":   # 2 s on at pps, 8 s off
        n, t0 = 0, time.time()
        while time.time() - t0 < seconds:
            n += paced(min(2.0, seconds - (time.time() - t0)), pps, lambda: s.sendto(coap_con_post(rng), dst), rng)
            time.sleep(max(0.0, min(8.0, seconds - (time.time() - t0))))
        return n
    if variant == "multi":     # 8 senders (source ports) sharing the total rate pps
        socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(8)]
        return paced(seconds, pps, lambda: rng.choice(socks).sendto(coap_con_post(rng), dst), rng, jitter=True)
    raise SystemExit(f"unknown flood variant {variant}")


def scan(target, variant, seconds, pps, rng):
    ports = list(range(1, 1025))
    rng.shuffle(ports)
    sent = 0
    t0 = time.perf_counter()
    for port in ports:
        if time.perf_counter() - t0 >= seconds:
            break
        if variant in ("tcp_fast", "tcp_slow"):
            c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c.settimeout(0.3)
            try:
                c.connect_ex((target, port))
            finally:
                c.close()
        elif variant == "udp_fast":
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.sendto(coap_get_core(rng) if port == COAP_PORT else b"\x00", (target, port))
            u.close()
        elif variant == "coap_probe":   # only the CoAP port, new source port each time
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.sendto(coap_get_core(rng), (target, COAP_PORT))
            u.close()
        else:
            raise SystemExit(f"unknown scan variant {variant}")
        sent += 1
        due = t0 + sent / pps
        time.sleep(max(0.0, due - time.perf_counter()))
    return sent


def spoof(target, variant, seconds, pps, rng):
    import asyncio
    import aiocoap
    from aiocoap.edhoc import CoseKeyForEdhoc, EdhocCredentials
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "common"))
    import edhoc_creds
    import cbor2

    async def one(ctx):
        if variant == "plaintext":
            msg = aiocoap.Message(code=aiocoap.POST, uri=f"coap://{target}/log",
                                  payload=json.dumps({"node": "truck-01", "temp_a_c": round(rng.uniform(2, 8), 2)}).encode())
            await asyncio.wait_for(ctx.request(msg).response, 10)
        else:  # rogue: a fresh unknown EDHOC key every time
            key = CoseKeyForEdhoc.generate()
            ctx.client_credentials[f"coap://{target}/*"] = EdhocCredentials(
                suite=edhoc_creds.SUITE, method=edhoc_creds.METHOD, own_cred_style="by-value",
                own_cred=key.as_ccs(kid=bytes([rng.randrange(16, 250)]), subject="rogue-truck"),
                private_key=key.secret_to_map(),
                peer_cred=cbor2.load(open(Path(edhoc_creds.DIR) / "server.ccs", "rb")))
            await asyncio.wait_for(ctx.request(aiocoap.Message(code=aiocoap.POST, uri=f"coap://{target}/log",
                                                               payload=b'{"temp_a_c": 5}')).response, 10)

    async def run():
        n, t0 = 0, time.time()
        while time.time() - t0 < seconds:
            ctx = await aiocoap.Context.create_client_context()
            try:
                await one(ctx)
            except Exception:
                pass   # rejected or no answer: that is the expected outcome
            await ctx.shutdown()
            n += 1
            await asyncio.sleep(max(0.0, rng.expovariate(pps)) if pps > 0 else 1.0)
        return n

    return asyncio.run(run())


KINDS = {"flood": flood, "scan": scan, "spoof": spoof}
CLASS_NAME = {"flood": "flooding", "scan": "scanning", "spoof": "spoofing"}


def episode(target, cls, variant, seconds, pps, rng, logf):
    seconds = max(1.0, min(MAX_S, seconds))
    if too_hot():
        print(f"[{time.strftime('%H:%M:%S')}] skipped {cls}/{variant}: CPU at or above {HOT_C:g} C", flush=True)
        return
    pps = max(0.01, min(MAX_PPS, pps or DEFAULTS[variant]))   # never above the cap, never zero or negative
    start = time.time()
    print(f"[{time.strftime('%H:%M:%S')}] {cls}/{variant} -> {target} for {seconds:g} s at {pps:g}/s", flush=True)
    sent = KINDS[cls](target, variant, seconds, pps, rng)
    end = time.time()
    rec = {"t": end, "event": "episode", "cls": CLASS_NAME[cls], "variant": variant, "start": start, "end": end,
           "pps": pps, "sent": sent, "target": target, "attacker_ip": own_ip_for(target)}
    logf.write(json.dumps(rec) + "\n")
    logf.flush()
    print(f"  sent {sent}", flush=True)


def own_ip_for(target):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target, 9))
        return s.getsockname()[0]
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser(description="Req2 attack generators (own LAN devices only)")
    ap.add_argument("--target", required=True, help="hop machine LAN IP")
    ap.add_argument("--cls", choices=list(KINDS))
    ap.add_argument("--variant")
    ap.add_argument("--seconds", type=float, default=30)
    ap.add_argument("--pps", type=float)
    ap.add_argument("--schedule", help='JSON: {"episodes": [{"wait": s, "cls", "variant", "seconds", "pps"}]}')
    ap.add_argument("--log", default="attacker_log.jsonl")
    ap.add_argument("--seed", type=int)
    args = ap.parse_args()
    target = private_target(args.target)
    rng = random.Random(args.seed)
    with open(args.log, "a", encoding="utf-8") as logf:
        if args.schedule:
            for ep in json.loads(Path(args.schedule).read_text(encoding="utf-8"))["episodes"]:
                time.sleep(ep.get("wait", 0))
                episode(target, ep["cls"], ep["variant"], ep.get("seconds", 30), ep.get("pps"), rng, logf)
        else:
            episode(target, args.cls, args.variant, args.seconds, args.pps, rng, logf)


if __name__ == "__main__":
    main()
