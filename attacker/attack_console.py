"""Mehfooz Cargo - attacker side, web version (runs on the laptop).

Same attack code as the terminal version: it imports make_packet() and send() from flood.py.
Serves the split-screen attack console at http://127.0.0.1:8095
(left = this laptop's numbers, right = the Pi guard's own numbers, read straight from the Pi).

Our own devices only: private LAN IPv4 targets, max 5000 packets/s, max 60 s per attack.
Run (repo root):  .venv\\Scripts\\python attacker\\attack_console.py --pi mehfooz-node.local
"""
import argparse
import asyncio
import inspect
import json
import os
import threading
import time
import urllib.request

from aiohttp import web

import flood

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "..", "webapp", "attack-console", "index.html")
PI_WEB = 8096

lock = threading.Lock()
state = {"running": False, "mode": None, "pps": 0, "sent": 0, "sent_bytes": 0, "started": None, "sample": None}
events, event_id = [], 0
stop_flag = threading.Event()


def emit(kind, **data):
    global event_id
    with lock:
        event_id += 1
        events.append({"id": event_id, "t": time.time(), "kind": kind, **data})
        del events[:-200]
    print(f"[{time.strftime('%H:%M:%S')}] {kind}: {data}", flush=True)


def run_attack(target, mode, pps, seconds):
    with lock:
        state.update(running=True, mode=mode, pps=pps, started=time.time())
    emit("ATTACK_START", mode=mode, pps=pps, seconds=seconds, target=f"{target}:{flood.PI_UDP}")

    def on_packet(n, pkt):
        with lock:
            state["sent"] += 1
            state["sent_bytes"] += len(pkt)
            if n == 1 or n % 50 == 0:
                state["sample"] = pkt.hex(" ")

    sent = flood.send(target, mode, pps, seconds, on_packet, stop_flag)
    with lock:
        state.update(running=False, pps=0)
    emit("ATTACK_STOP", mode=mode, sent=sent)
    stop_flag.clear()


def make_app(target, pi_host):
    app = web.Application()

    async def index(_):
        return web.FileResponse(PAGE)

    async def config(_):
        return web.json_response({"target": target, "pi_host": pi_host, "pi_web": f"http://{target}:{PI_WEB}",
                                  "udp_port": flood.PI_UDP, "max_pps": flood.MAX_PPS, "max_s": flood.MAX_S,
                                  "modes": flood.DEFAULT_RATE})

    async def attack(req):
        body = await req.json()
        mode = body.get("mode")
        if mode not in flood.DEFAULT_RATE:
            return web.json_response({"error": "unknown mode"}, status=400)
        if state["running"]:
            return web.json_response({"error": "already running"}, status=409)
        pps = max(1, min(flood.MAX_PPS, int(body.get("pps", flood.DEFAULT_RATE[mode]))))
        seconds = max(1, min(flood.MAX_S, float(body.get("seconds", 15))))
        threading.Thread(target=run_attack, args=(target, mode, pps, seconds), daemon=True).start()
        return web.json_response({"ok": True, "mode": mode, "pps": pps, "seconds": seconds})

    async def stop(_):
        stop_flag.set()
        return web.json_response({"ok": True})

    async def code(_):
        segs = [dict(zip(("lines", "start"), inspect.getsourcelines(f))) for f in (flood.make_packet, flood.send)]
        return web.json_response({"file": "attacker/flood.py", "segments": segs})

    async def server_state(_):
        """Is the truck still getting its encrypted readings through? Ask the laptop server."""
        def get():
            with urllib.request.urlopen("http://127.0.0.1:8080/api/state", timeout=2) as r:
                return json.load(r)
        try:
            d = await asyncio.to_thread(get)
            last = d["readings"][-1] if d["readings"] else None
            return web.json_response({"ok": True, "accepted": d["counts"]["accepted"],
                                      "last_seq": last and last["reading"]["seq"],
                                      "last_age_s": last and round(time.time() - last["rx"], 1),
                                      "last_temp_a": last and last["reading"]["temp_a_c"],
                                      "simulated": last and last["reading"].get("simulated")})
        except Exception as e:
            return web.json_response({"ok": False, "error": type(e).__name__})

    async def stream(req):
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream", "Cache-Control": "no-cache"})
        await resp.prepare(req)
        sent_id, last_n, last_t = event_id, state["sent"], time.perf_counter()
        try:
            while True:
                await asyncio.sleep(0.25)
                now = time.perf_counter()
                with lock:
                    snap = dict(state)
                    new = [e for e in events if e["id"] > sent_id]
                if new:
                    sent_id = new[-1]["id"]
                snap["sent_pps"] = round((snap["sent"] - last_n) / (now - last_t), 1)
                snap["t"] = time.time()
                last_n, last_t = snap["sent"], now
                await resp.write(f"data: {json.dumps({'snap': snap, 'events': new})}\n\n".encode())
        except (ConnectionResetError, asyncio.CancelledError):
            pass
        return resp

    app.router.add_get("/", index)
    app.router.add_get("/api/config", config)
    app.router.add_post("/api/attack", attack)
    app.router.add_post("/api/stop", stop)
    app.router.add_get("/api/code", code)
    app.router.add_get("/api/server", server_state)
    app.router.add_get("/api/events", stream)
    return app


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pi", default="mehfooz-node.local", help="Pi host name or LAN IP")
    ap.add_argument("--port", type=int, default=8095)
    args = ap.parse_args()
    target = flood.resolve_private(args.pi)
    print(f"attack console -> {args.pi} = {target}:{flood.PI_UDP}   open http://127.0.0.1:{args.port}")
    web.run_app(make_app(target, args.pi), host="127.0.0.1", port=args.port, print=None)
