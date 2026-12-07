"""Mehfooz Cargo - Pi side: flood guard on the truck node (runs on the Pi 4).

What it does, all real (no simulated numbers in this file):
  1. Listens on UDP 5683, the truck's CoAP port, and counts every packet per source IP.
  2. Flood rule: more than FLOOD_LIMIT packets inside any FLOOD_WINDOW_S seconds from one IP.
  3. On a hit it adds that IP to an nftables set with a timeout. A kernel rule then drops
     every later packet from that IP to port 5683 BEFORE it reaches Python, so the flood
     costs the Pi almost nothing. Other ports are untouched, so the truck node keeps
     sending its readings to the laptop server.
  4. Streams its own view (packets/s, kernel drop counter, CPU, events) as Server-Sent Events
     on http://<pi>:8096/events for the live dashboard. /code returns this file's source.

  5. Prints a raw log in the terminal: one line per packet while traffic is slow, a sample
     plus one STAT line per second while flooding, and the exact nft command when it blocks.

Needs: Python 3 stdlib only, nftables, passwordless sudo for `nft` (set up at first boot).
Run on the Pi:  pi/run_guard_in_terminal.sh   (or the systemd user service mehfooz-guard)
"""
import collections
import inspect
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UDP_PORT = 5683
WEB_PORT = 8096
FLOOD_WINDOW_S = 1.0     # sliding window
FLOOD_LIMIT = 50         # >50 packets in 1 s from one IP = flood (a truck node sends 1 every 5 s)
BLOCK_S = 30             # kernel block length, then nftables removes the IP by itself
TABLE, SET = "mehfooz_guard", "blocked"
HERE = os.path.dirname(os.path.abspath(__file__))
EVENT_LOG = os.path.join(HERE, "..", "data", "guard_events.jsonl")   # git-ignored
PRINT_SLOW = 20          # print every packet while a source has <= 20 in the window
PRINT_EVERY = 500        # while flooding, print 1 packet in 500

COLOUR = sys.stdout.isatty() or os.environ.get("FORCE_COLOR")
RED, YEL, GRN, CYN, DIM, BOLD, END = (("\033[91m", "\033[93m", "\033[92m", "\033[96m", "\033[2m", "\033[1m", "\033[0m")
                                      if COLOUR else ("",) * 7)


def ts():
    return time.strftime("%H:%M:%S") + f".{int((time.time() % 1) * 1000):03d}"


def out(line):
    print(line, flush=True)

lock = threading.RLock()   # re-entrant: block() and emit() run while the packet loop holds it
stats = {"rx_total": 0, "rx_coap": 0, "rx_other": 0, "bytes_total": 0}
per_ip = collections.defaultdict(collections.deque)    # ip -> arrival times inside the window
ip_total = collections.Counter()
blocked = {}                                            # ip -> unblock time (monotonic)
events = collections.deque(maxlen=200)
event_id = 0
last_pkt = {}


def nft(*args, json_out=False):
    cmd = ["sudo", "-n", "nft"] + (["-j"] if json_out else []) + list(args)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=5)


def setup_firewall():
    """One table, one set with timeouts, one counted drop rule. Recreated clean on every start."""
    nft("delete", "table", "inet", TABLE)
    rules = f"""
table inet {TABLE} {{
  set {SET} {{ type ipv4_addr; flags timeout; }}
  chain input {{
    type filter hook input priority -10; policy accept;
    ip saddr @{SET} udp dport {UDP_PORT} counter drop comment "flood_drop"
  }}
}}"""
    r = subprocess.run(["sudo", "-n", "nft", "-f", "-"], input=rules, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("nft setup failed: " + r.stderr)


def kernel_dropped():
    """Read the packet/byte counter of the drop rule straight from the kernel."""
    r = nft("list", "chain", "inet", TABLE, "input", json_out=True)
    try:
        for item in json.loads(r.stdout)["nftables"]:
            rule = item.get("rule")
            if rule and rule.get("comment") == "flood_drop":
                for e in rule["expr"]:
                    if "counter" in e:
                        return e["counter"]["packets"], e["counter"]["bytes"]
    except (ValueError, KeyError):
        pass
    return None, None


def emit(kind, **data):
    global event_id
    with lock:
        event_id += 1
        ev = {"id": event_id, "t": time.time(), "kind": kind, **data}
        events.append(ev)
    os.makedirs(os.path.dirname(EVENT_LOG), exist_ok=True)
    with open(EVENT_LOG, "a") as f:
        f.write(json.dumps(ev) + "\n")
    d = data
    if kind == "BLOCKED":
        out(f"{BOLD}{RED}[{ts()}] !!! FLOOD from {d['ip']}: {FLOOD_LIMIT + 1} packets in {d['detect_ms']} ms "
            f"(~{d['rate_pps']} pkt/s) > limit {d['limit']} per {d['window_s']} s{END}")
        out(f"{YEL}[{ts()}] >>> sudo nft add element inet {TABLE} {SET} {{ {d['ip']} timeout {d['block_s']}s }}"
            f"   ({d['nft_ms']} ms, {'ok' if d['ok'] else 'FAILED ' + d['err']}){END}")
        out(f"{YEL}[{ts()}] >>> kernel now drops {d['ip']} -> udp/{UDP_PORT} before it reaches this program{END}")
    elif kind == "UNBLOCKED":
        out(f"{GRN}[{ts()}] <<< {d['ip']} removed from the block set after {d['after_s']} s (nftables timeout){END}")
    elif kind == "GUARD_UP":
        out(f"{BOLD}{CYN}== Mehfooz Cargo flood guard (Pi 4) =={END}")
        out(f"listening   udp/{d['port']} (the truck's CoAP port)")
        out(f"rule        {d['rule']}  ->  block {d['block_s']} s in the kernel (nftables table inet {TABLE})")
        out(f"{DIM}print       every packet while slow; when flooding 1 in {PRINT_EVERY} plus a STAT line per second{END}\n")
    else:
        out(f"[{ts()}] {kind}: {data}")


def is_coap(pkt):
    """CoAP header: version must be 1 (RFC 7252 section 3)."""
    return len(pkt) >= 4 and pkt[0] >> 6 == 1


# ---- the detection rule (shown live on the dashboard) ----------------------------------
def check_flood(ip, now):
    q = per_ip[ip]
    q.append(now)                                   # line A: count this packet
    while q and now - q[0] > FLOOD_WINDOW_S:        # line B: forget packets older than the window
        q.popleft()
    if len(q) > FLOOD_LIMIT and ip not in blocked:  # line C: too many in the window?
        block(ip, rate=len(q) / max(now - q[0], 1e-3), first_seen=q[0], now=now)


def block(ip, rate, first_seen, now):
    t0 = time.perf_counter()
    r = nft("add", "element", "inet", TABLE, SET, f"{{ {ip} timeout {BLOCK_S}s }}")  # line D: kernel drop
    ms = (time.perf_counter() - t0) * 1000
    blocked[ip] = time.monotonic() + BLOCK_S
    emit("BLOCKED", ip=ip, rate_pps=round(rate), window_s=FLOOD_WINDOW_S, limit=FLOOD_LIMIT,
         detect_ms=round((now - first_seen) * 1000), nft_ms=round(ms, 1), block_s=BLOCK_S,
         ok=r.returncode == 0, err=r.stderr.strip())
# ------------------------------------------------------------------------------------------


def udp_loop():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.bind(("0.0.0.0", UDP_PORT))
    while True:
        pkt, (ip, port) = s.recvfrom(2048)
        now = time.monotonic()
        with lock:
            stats["rx_total"] += 1
            stats["bytes_total"] += len(pkt)
            coap = is_coap(pkt)
            stats["rx_coap" if coap else "rx_other"] += 1
            ip_total[ip] += 1
            last_pkt.update(ip=ip, port=port, size=len(pkt), coap=coap, head=pkt[:16].hex(" "))
            check_flood(ip, now)
            n_win = len(per_ip[ip])
            if n_win <= PRINT_SLOW or ip_total[ip] % PRINT_EVERY == 0:
                kind = (f"CoAP mid={int.from_bytes(pkt[2:4], 'big'):<5}" if coap
                        else f"{RED}not CoAP (version {pkt[0] >> 6}){END}")
                tag = "" if n_win <= PRINT_SLOW else f"  {DIM}(1 in {PRINT_EVERY}){END}"
                out(f"{DIM}[{ts()}]{END} {CYN}RX{END} {ip}:{port:<5} {len(pkt):>3} B  {kind}  "
                    f"window {n_win:>3}/{FLOOD_LIMIT}{tag}")


def cpu_times():
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:]]
    idle = v[3] + v[4]
    return sum(v), idle


def cpu_temp():
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as f:
            return round(int(f.read()) / 1000, 1)
    except OSError:
        return None


snapshot = {}


def sampler():
    """Every 250 ms: rates from the counters, kernel drop counter, CPU load, unblock check."""
    last_t, last_rx, last_drop = time.monotonic(), 0, 0
    last_cpu = cpu_times()
    sec = {"t": last_t, "rx": 0.0, "drop": 0.0}
    while True:
        time.sleep(0.25)
        now = time.monotonic()
        drop_p, drop_b = kernel_dropped()
        tot, idle = cpu_times()
        dt = now - last_t
        with lock:
            rx = stats["rx_total"]
            for ip, q in per_ip.items():                     # age out windows of quiet sources
                while q and now - q[0] > FLOOD_WINDOW_S:
                    q.popleft()
            for ip in [i for i, until in blocked.items() if now >= until]:
                del blocked[ip]
                per_ip.pop(ip, None)
                emit("UNBLOCKED", ip=ip, after_s=BLOCK_S)
            dtot, didle = tot - last_cpu[0], idle - last_cpu[1]
            snapshot.update({
                "t": time.time(),
                "rx_pps": round((rx - last_rx) / dt, 1),
                "drop_pps": round(((drop_p or 0) - last_drop) / dt, 1),
                "rx_total": rx, "rx_coap": stats["rx_coap"], "rx_other": stats["rx_other"],
                "bytes_total": stats["bytes_total"],
                "kernel_dropped": drop_p, "kernel_dropped_bytes": drop_b,
                "cpu_pct": round(100 * (1 - didle / dtot), 1) if dtot else 0,
                "cpu_c": cpu_temp(),
                "blocked": {ip: round(until - now, 1) for ip, until in blocked.items()},
                "window": {ip: len(q) for ip, q in per_ip.items() if q},
                "top_sources": ip_total.most_common(4),
                "last_pkt": dict(last_pkt),
                "rule": {"window_s": FLOOD_WINDOW_S, "limit": FLOOD_LIMIT, "block_s": BLOCK_S, "port": UDP_PORT},
            })
            last_t, last_rx, last_drop, last_cpu = now, rx, drop_p or 0, (tot, idle)
            sec["rx"] += snapshot["rx_pps"] * dt
            sec["drop"] += snapshot["drop_pps"] * dt
            if now - sec["t"] >= 1.0:                      # one STAT line per second while anything happens
                if sec["rx"] >= 1 or sec["drop"] >= 1:
                    span = now - sec["t"]
                    bl = ", ".join(f"{ip} ({s:.0f} s left)" for ip, s in snapshot["blocked"].items()) or "none"
                    out(f"{YEL}[{ts()}] STAT reached guard {sec['rx'] / span:6.0f}/s   "
                        f"kernel dropped {sec['drop'] / span:6.0f}/s (total {drop_p})   "
                        f"cpu {snapshot['cpu_pct']:4.0f}%   blocked: {bl}{END}")
                sec.update(t=now, rx=0.0, drop=0.0)


class Web(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _head(self, ctype):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()

    def do_GET(self):
        if self.path == "/code":
            segs = [dict(zip(("lines", "start"), inspect.getsourcelines(f))) for f in (check_flood, block)]
            self._head("application/json")
            self.wfile.write(json.dumps({"file": "guard.py", "segments": segs}).encode())
        elif self.path.startswith("/events"):
            self._head("text/event-stream")
            sent = event_id
            try:
                while True:
                    with lock:
                        new = [e for e in events if e["id"] > sent]
                        snap = dict(snapshot)
                    if new:
                        sent = new[-1]["id"]
                    self.wfile.write(f"data: {json.dumps({'snap': snap, 'events': new})}\n\n".encode())
                    self.wfile.flush()
                    time.sleep(0.25)
            except (BrokenPipeError, ConnectionResetError):
                return
        else:
            self.send_error(404)


if __name__ == "__main__":
    setup_firewall()
    threading.Thread(target=udp_loop, daemon=True).start()
    threading.Thread(target=sampler, daemon=True).start()
    emit("GUARD_UP", port=UDP_PORT, rule=f">{FLOOD_LIMIT} pkts in {FLOOD_WINDOW_S}s per IP", block_s=BLOCK_S)
    ThreadingHTTPServer(("0.0.0.0", WEB_PORT), Web).serve_forever()
