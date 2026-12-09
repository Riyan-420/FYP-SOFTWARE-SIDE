"""Mehfooz Cargo testbed: untrusted hop (part 2 of the architecture slide).

A plain UDP relay between the truck node and the server. It has NO keys.
It can read only what OSCORE leaves visible (CoAP header, token, OSCORE option = key id + sequence number)
and the size/timing of packets. The encrypted log + tag is opaque to it.

It also plays the attacker for the demo (our own devices only):
  - tamper: flip one byte of the next request's ciphertext  -> server must reject (tag check)
  - replay: resend the last captured request with a new CoAP message ID -> server must reject (replay window)
And it runs a simple rate rule for floods (placeholder for the ML detector, Req2).

Listens on 0.0.0.0:5683 (truck node), forwards to 127.0.0.1:5684 (server).
Status/controls on http://127.0.0.1:8081 (used by the dashboard).
Run:  .venv\\Scripts\\python server\\hop.py
"""
import argparse
import asyncio
import json
import logging
import os
import random
import time
from collections import deque, defaultdict

from aiohttp import web

LISTEN = ("0.0.0.0", 5683)
SERVER = ("127.0.0.1", 5684)
WEB_PORT = 8081
FLOOD_WINDOW_S, FLOOD_LIMIT = 5.0, 50  # >50 packets in 5 s from one source = alert

log = logging.getLogger("mehfooz.hop")
TYPES = ["CON", "NON", "ACK", "RST"]
OPT_NAMES = {3: "Uri-Host", 7: "Uri-Port", 9: "OSCORE", 11: "Uri-Path", 12: "Content-Format",
             35: "Proxy-Uri", 39: "Proxy-Scheme", 252: "Echo", 4: "ETag", 14: "Max-Age"}


def parse_coap(data: bytes) -> dict:
    """Decode only what any hop can see. Never touches the ciphertext."""
    if len(data) < 4 or data[0] >> 6 != 1:
        return {"valid": False, "bytes": len(data)}
    tkl = data[0] & 0x0F
    code = data[1]
    out = {"valid": True, "bytes": len(data), "type": TYPES[(data[0] >> 4) & 3],
           "code": f"{code >> 5}.{code & 0x1F:02d}", "mid": int.from_bytes(data[2:4], "big"),
           "token": data[4:4 + tkl].hex(), "options": [], "oscore": None, "payload_bytes": 0}
    i, num = 4 + tkl, 0
    try:
        while i < len(data):
            if data[i] == 0xFF:
                out["payload_bytes"] = len(data) - i - 1
                out["payload_head"] = data[i + 1:i + 13].hex(" ")
                break
            delta, length = data[i] >> 4, data[i] & 0x0F
            i += 1
            if delta == 13: delta = data[i] + 13; i += 1
            elif delta == 14: delta = int.from_bytes(data[i:i + 2], "big") + 269; i += 2
            if length == 13: length = data[i] + 13; i += 1
            elif length == 14: length = int.from_bytes(data[i:i + 2], "big") + 269; i += 2
            num += delta
            val = data[i:i + length]
            i += length
            out["options"].append(OPT_NAMES.get(num, str(num)))
            if num == 9:
                out["oscore"] = parse_oscore_option(val)
    except IndexError:
        out["valid"] = False
    return out


def parse_oscore_option(v: bytes) -> dict:
    """RFC 8613 6.1: flags | partial IV (= sender sequence number) | kid context | kid"""
    if not v:
        return {"note": "empty (response)"}
    n, k, h = v[0] & 0x07, bool(v[0] & 0x08), bool(v[0] & 0x10)
    i = 1
    piv = v[i:i + n]; i += n
    if h:
        s = v[i]; i += 1 + s
    return {"seq": int.from_bytes(piv, "big") if piv else None, "kid": v[i:].hex() if k else None}


class Hop:
    def __init__(self, log_file=None, idle_s=None):
        # Req2 lab options, both off by default (then the hop behaves exactly as before):
        # log_file: one JSON line per datagram the hop sees (headers only, never payload bytes)
        # idle_s: close upstream sockets unused for this long (many-sender attacks open one each)
        self.logf = open(log_file, "a", encoding="utf-8", buffering=1) if log_file else None
        self.idle_s = idle_s
        self.last_used = {}
        self.detector = None   # Req2 live detector, set in main() only with --detector
        # Req2 lab: drop/delay on the link just before the hop (set through /drop and /delay)
        self.drop_p, self.drop_until, self.delay_ms, self.delay_until = 0.0, 0.0, 0, 0.0
        self.front = None                       # transport facing the truck node
        self.upstreams = {}                     # node addr -> transport to server
        self.packets = deque(maxlen=40)         # what the hop saw
        self.alerts = deque(maxlen=30)
        self.counts = defaultdict(int)
        self.rate = defaultdict(deque)
        self.last_request = None
        self.history = deque(maxlen=200)    # (OSCORE kid, request) for old-session replay
        self.tamper_next = False
        self.started = time.time()

    def see(self, direction, src, data, note=""):
        p = parse_coap(data)
        p.update({"t": time.time(), "dir": direction, "src": f"{src[0]}:{src[1]}", "note": note})
        self.packets.append(p)
        self.counts[direction] += 1
        if self.logf or self.detector:
            rec = {k: v for k, v in p.items() if k != "payload_head"}
            if self.logf:
                self.logf.write(json.dumps(rec, separators=(",", ":")) + "\n")
            if self.detector:
                self.detector.add(rec)

    def check_flood(self, src):
        q, now = self.rate[src[0]], time.time()
        q.append(now)
        while q and now - q[0] > FLOOD_WINDOW_S:
            q.popleft()
        if len(q) == FLOOD_LIMIT + 1:
            self.alert("flood", f"{len(q)} packets in {FLOOD_WINDOW_S:.0f} s from {src[0]} (limit {FLOOD_LIMIT})")

    def alert(self, kind, detail):
        self.alerts.append({"t": time.time(), "kind": kind, "detail": detail})
        log.warning("ALERT %s: %s", kind, detail)

    def mark(self, note, addr, data):
        """Ground truth for a packet the hop never saw (dropped before it): log only, never a feature."""
        if self.logf:
            self.logf.write(json.dumps({"t": time.time(), "dir": "link-attack", "src": f"{addr[0]}:{addr[1]}",
                                        "bytes": len(data), "note": note}, separators=(",", ":")) + "\n")

    async def from_node(self, data, addr):
        self.check_flood(addr)
        note = ""
        now = time.time()
        if now < self.drop_until and random.random() < self.drop_p:
            self.mark(f"DROPPED on the link before the hop (p={self.drop_p})", addr, data)
            return
        if now < self.delay_until and self.delay_ms:
            await asyncio.sleep(self.delay_ms / 1000)
            note = f"DELAYED on the link before the hop ({self.delay_ms} ms)"
        if self.tamper_next and len(data) > 8 and b"\xff" in data:
            pos = len(data) - 1 - 3          # inside the encrypted part (last 8 bytes = auth tag)
            data = data[:pos] + bytes([data[pos] ^ 0x01]) + data[pos + 1:]
            self.tamper_next = False
            note = "TAMPERED by hop (1 bit flipped in the encrypted part)"
            self.alert("attack-demo", "hop flipped one bit in a request; server should reject it")
        else:
            self.last_request = data
            kid = (parse_coap(data).get("oscore") or {}).get("kid")
            if kid:
                self.history.append((kid, data))
        self.see("node->server", addr, data, note)
        up = self.upstreams.get(addr)
        if up is None:
            loop = asyncio.get_running_loop()
            up, _ = await loop.create_datagram_endpoint(
                lambda: _Back(self, addr), remote_addr=SERVER)
            self.upstreams[addr] = up
        if self.idle_s:
            self.last_used[addr] = time.monotonic()
        up.sendto(data)

    def from_server(self, data, node_addr):
        self.see("server->node", SERVER, data)
        self.front.sendto(data, node_addr)

    async def reap_idle(self):
        """Close upstream sockets that have been idle longer than idle_s (lab option)."""
        while True:
            await asyncio.sleep(30)
            now = time.monotonic()
            for addr in [a for a, t in self.last_used.items() if now - t > self.idle_s]:
                self.upstreams.pop(addr).close()
                del self.last_used[addr]

    async def replay(self, old_session=False):
        pick = self.last_request
        if old_session:
            # newest captured request whose OSCORE key id differs from the current session's
            current = self.history[-1][0] if self.history else None
            pick = next((d for k, d in reversed(self.history) if k != current), None)
        if not pick:
            return "nothing captured yet" if not old_session else "no request from an older session captured"
        d = bytearray(pick)
        d[2:4] = os.urandom(2)               # new message ID dodges CoAP duplicate detection
        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        tr, _ = await loop.create_datagram_endpoint(lambda: _Once(fut), remote_addr=SERVER)
        tr.sendto(bytes(d))
        self.see("node->server", ("hop-replay", 0), bytes(d), "REPLAYED by hop (old request, new message ID)")
        self.alert("attack-demo", "hop replayed an old request; server should reject it")
        try:
            resp = await asyncio.wait_for(fut, 3)
            self.see("server->node", SERVER, resp, "answer to the replay (not forwarded)")
            r = parse_coap(resp)
            return f"server answered {r.get('code')}"
        except asyncio.TimeoutError:
            return "no answer from server"
        finally:
            tr.close()


class _Front(asyncio.DatagramProtocol):
    def __init__(self, hop): self.hop = hop
    def connection_made(self, t): self.hop.front = t
    def datagram_received(self, data, addr): asyncio.ensure_future(self.hop.from_node(data, addr))


class _Back(asyncio.DatagramProtocol):
    def __init__(self, hop, node_addr): self.hop, self.node_addr = hop, node_addr
    def datagram_received(self, data, addr): self.hop.from_server(data, self.node_addr)


class _Once(asyncio.DatagramProtocol):
    def __init__(self, fut): self.fut = fut
    def datagram_received(self, data, addr):
        if not self.fut.done(): self.fut.set_result(data)


def make_web(hop):
    app = web.Application()

    @web.middleware
    async def cors(request, handler):
        resp = await handler(request)
        resp.headers["Access-Control-Allow-Origin"] = "http://127.0.0.1:8080"
        return resp
    app.middlewares.append(cors)

    async def state(_):
        return web.json_response({"counts": hop.counts, "packets": list(hop.packets)[-25:],
                                  "alerts": list(hop.alerts)[-15:], "tamper_armed": hop.tamper_next,
                                  "has_capture": hop.last_request is not None})

    async def tamper(_):
        hop.tamper_next = True
        return web.json_response({"ok": True, "msg": "next request will be tampered"})

    async def replay(_):
        return web.json_response({"ok": True, "msg": await hop.replay()})

    async def replay_old(_):
        return web.json_response({"ok": True, "msg": await hop.replay(old_session=True)})

    app.router.add_get("/state", state)
    app.router.add_post("/tamper", tamper)
    app.router.add_post("/replay", replay)
    app.router.add_post("/replay_old", replay_old)

    async def drop(req):   # Req2 lab: {"p": 0.2, "seconds": 180}
        b = await req.json()
        hop.drop_p, hop.drop_until = float(b.get("p", 0.2)), time.time() + float(b.get("seconds", 60))
        hop.alert("attack-demo", f"link drops {hop.drop_p:.0%} of requests for {b.get('seconds', 60)} s")
        return web.json_response({"ok": True, "msg": f"dropping p={hop.drop_p}"})

    async def delay(req):  # Req2 lab: {"ms": 2000, "seconds": 180}
        b = await req.json()
        hop.delay_ms, hop.delay_until = int(b.get("ms", 2000)), time.time() + float(b.get("seconds", 60))
        hop.alert("attack-demo", f"link delays requests by {hop.delay_ms} ms for {b.get('seconds', 60)} s")
        return web.json_response({"ok": True, "msg": f"delaying {hop.delay_ms} ms"})

    app.router.add_post("/drop", drop)
    app.router.add_post("/delay", delay)
    return app


async def main():
    ap = argparse.ArgumentParser(description="Mehfooz Cargo untrusted hop")
    ap.add_argument("--log-file", help="Req2 lab: append one JSON line per datagram (headers only)")
    ap.add_argument("--detector", help="Req2: folder with detector.joblib + detector_card.json (+ rules.joblib)")
    ap.add_argument("--alert-log", help="Req2: append live alerts here (with --detector)")
    ap.add_argument("--capture-file", help="Req2: tcpdump text output to read live (models with capture features)")
    ap.add_argument("--idle-close", type=float, default=300.0,
                    help="Req2 lab, with --log-file: close upstream sockets idle this many seconds")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    hop = Hop(args.log_file, args.idle_close if args.log_file else None)
    loop = asyncio.get_running_loop()
    if hop.idle_s:
        asyncio.ensure_future(hop.reap_idle())
    if args.detector:
        import sys
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # repo root, for req2
        from req2.live import LiveDetector
        hop.detector = LiveDetector(args.detector, args.alert_log, args.capture_file)
        log.info("Req2 live detector on: %s, window %g s", hop.detector.card["model"], hop.detector.w)

        async def detect_loop():
            while True:
                await asyncio.sleep(1.0)
                for a in hop.detector.tick():
                    hop.alerts.append(a)
                    log.warning("ALERT %s: %s", a["kind"], a["detail"])
        asyncio.ensure_future(detect_loop())
    await loop.create_datagram_endpoint(lambda: _Front(hop), local_addr=LISTEN)
    runner = web.AppRunner(make_web(hop))
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", WEB_PORT).start()
    log.info("hop listening on %s:%s -> server %s:%s, status on http://127.0.0.1:%s", *LISTEN, *SERVER, WEB_PORT)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
