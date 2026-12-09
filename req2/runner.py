"""Req2 session runner: records one lab session end to end. Runs on the hop machine (Mac or Windows).

It starts server.py (with --verdict-log) and hop.py (with --log-file) on this machine, starts the
lab truck node on the Pi over SSH (in ~/arsalan-req2 only), fires the hop-side attacks of the schedule,
then stops everything, copies the Pi's node log and adds one row to sessions.csv.

Usage (repo root):
  python -m req2.runner --schedule req2/schedules/normal_steady.json --tag dryrun
  python -m req2.runner --schedule ... --hop-ip 192.168.1.117 --pi mehfooz-node --data-dir "D:/req2-data"
"""
import argparse
import csv
import json
import os
import platform
import random
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from req2.common import REPO, KeepAwake, data_dir, own_ip

PI_DIR = "~/arsalan-req2"
HOP_WEB = "http://127.0.0.1:8081"
HOP_ACTIONS = {"tamper", "replay", "replay_old", "drop", "delay"}   # POST endpoints on hop.py
SHEET_COLS = ["session_id", "tag", "scenario", "start", "end", "hop_ip", "hop_os", "attacker_ip",
              "node_args", "seed", "schedule", "notes"]


def log_line(f, **rec):
    f.write(json.dumps({"t": time.time(), **rec}, separators=(",", ":")) + "\n")
    f.flush()


def hop_post(action, body=None):
    data = json.dumps(body or {}).encode()
    req = urllib.request.Request(f"{HOP_WEB}/{action}", data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def ssh(pi, command, check=True):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", pi, command],
                          capture_output=True, text=True, timeout=60, check=check)


def start_local(name, args, out_dir):
    f = open(out_dir / f"{name}.stdout.log", "w", encoding="utf-8")
    p = subprocess.Popen([sys.executable, "-u", str(REPO / "server" / f"{name}.py")] + args,
                         cwd=REPO, stdout=f, stderr=subprocess.STDOUT)
    return p, f


def pi_clock_offset(pi):
    """hop clock minus Pi clock, from the fastest of 3 SSH round trips (error about half that trip)."""
    best = None
    for _ in range(3):
        t0 = time.time()
        r = ssh(pi, "date +%s.%N")
        t1 = time.time()
        if best is None or t1 - t0 < best[0]:
            best = (t1 - t0, (t0 + t1) / 2 - float(r.stdout.strip()))
    return best[1], best[0]


def wait_port_ready(url, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        try:
            urllib.request.urlopen(url, timeout=1)
            return True
        except Exception:
            time.sleep(0.5)
    return False


def stop(p, f):
    p.terminate()
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        p.kill()
    f.close()


def expand(events, rng):
    """Schedule events -> concrete actions [(offset_s, event)]. 'count' repeats at 'every' s (+- 'spread' s)."""
    out = []
    for ev in events:
        for k in range(ev.get("count", 1)):
            at = ev["at"] + k * ev.get("every", 0) + rng.uniform(-ev.get("spread", 0), ev.get("spread", 0))
            out.append((max(0.0, at), ev))
    return sorted(out, key=lambda x: x[0])


def main():
    ap = argparse.ArgumentParser(description="Req2 session runner")
    ap.add_argument("--schedule", required=True, help="JSON schedule file")
    ap.add_argument("--hop-ip", help="this machine's LAN IP (default: detected); the Pi node sends here")
    ap.add_argument("--attacker-ip", default="", help="attacker device IP, recorded in sessions.csv")
    ap.add_argument("--pi", default="mehfooz-node", help="SSH name of the Pi")
    ap.add_argument("--data-dir")
    ap.add_argument("--tag", default="campaign", help="dryrun or campaign (dryrun data never trains)")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--notes", default="")
    ap.add_argument("--capture", metavar="IFACE", help="also run tcpdump on this interface (Mac: en0); needs sudo without a password prompt for tcpdump")
    ap.add_argument("--pi-attacks", metavar="SCHEDULE", help="attacker schedule (attacker_*.json) to run on the Pi "
                    "as the attacker device during this session (plan A3)")
    ap.add_argument("--attacker-log", help="attacker device's attack log; its episodes inside this session are copied in")
    args = ap.parse_args()

    sched_path = Path(args.schedule)
    sched = json.loads(sched_path.read_text(encoding="utf-8"))
    seed = args.seed if args.seed is not None else random.randrange(1_000_000)
    rng = random.Random(seed)
    detected = own_ip()
    hop_ip = args.hop_ip or detected
    if hop_ip != detected:
        sys.exit(f"--hop-ip {hop_ip} but this machine is {detected}: fix the IP or the flag")

    sid = time.strftime("%Y%m%d-%H%M%S") + "-" + sched["scenario"]
    root = data_dir(args.data_dir)
    out = root / "sessions" / sid
    out.mkdir(parents=True)
    (out / "schedule.json").write_text(json.dumps(sched, indent=2), encoding="utf-8")
    attack_log = open(out / "attacks.jsonl", "a", encoding="utf-8")
    node_args = f"{sched.get('node_args', '--interval 5')} --seed {seed}"
    start = time.time()
    print(f"session {sid}: hop {hop_ip}, {sched['duration_s']} s, node args: {node_args}")

    with KeepAwake():
        server, fs = start_local("server", ["--verdict-log", str(out / "server_verdicts.jsonl")], out)
        hop, fh = start_local("hop", ["--log-file", str(out / "hop.jsonl")], out)
        cap = None
        if args.capture and os.name == "nt":
            sys.exit("--capture uses tcpdump (Mac/Linux). On Windows record without it (plan D13, W3).")
        if args.capture:
            capf = open(out / "capture.txt", "w", encoding="utf-8")
            direct = os.access("/dev/bpf0", os.R_OK | os.W_OK)    # Mac: capture devices opened to the admin group
            cap = subprocess.Popen(([] if direct else ["sudo", "-n"]) + ["tcpdump", "-i", args.capture, "-n", "-tt", "-l", "-s", "96",
                                    f"src net {'.'.join(hop_ip.split('.')[:3])}.0/24 and dst host {hop_ip} and not src port 22"],
                                   stdout=capf, stderr=open(out / "capture.stderr.log", "w", encoding="utf-8"))
            time.sleep(2)
            if cap.poll() is not None:
                stop(hop, fh); stop(server, fs)
                sys.exit("tcpdump did not start (sudo needs a password?): see capture.stderr.log")
        if not (wait_port_ready("http://127.0.0.1:8080/api/state") and wait_port_ready(f"{HOP_WEB}/state")):
            stop(hop, fh); stop(server, fs)
            sys.exit("server or hop did not start; see the *.stdout.log files in " + str(out))
        r = ssh(args.pi, f"cd {PI_DIR} && mkdir -p logs && (nohup .venv/bin/python -u pi/node.py --hop {hop_ip} "
                         f"{node_args} > logs/{sid}.log 2>&1 & echo $!)")
        pi_pid = r.stdout.strip()
        log_line(attack_log, event="node_start", pi_pid=pi_pid, node_args=node_args)
        print(f"lab node started on the Pi (pid {pi_pid})")
        att_pid = None
        if args.pi_attacks:
            off, trip = pi_clock_offset(args.pi)
            ssh(args.pi, f"mkdir -p {PI_DIR}/req2")
            subprocess.run(["scp", "-q", "-o", "BatchMode=yes", str(REPO / "req2" / "__init__.py"),
                            str(REPO / "req2" / "attacks.py"), args.pi_attacks, f"{args.pi}:{PI_DIR}/req2/"], check=True)
            r = ssh(args.pi, f"cd {PI_DIR} && (nohup .venv/bin/python -u -m req2.attacks --target {hop_ip} "
                             f"--schedule req2/{Path(args.pi_attacks).name} --seed {seed} --log logs/{sid}.attacks.jsonl "
                             f"> logs/{sid}.attacks.log 2>&1 & echo $!)")
            att_pid = r.stdout.strip()
            log_line(attack_log, event="attacker_start", where="pi", pid=att_pid, schedule=Path(args.pi_attacks).name,
                     hop_minus_pi_s=off, ssh_trip_s=trip)
            print(f"attacks started on the Pi (pid {att_pid}), Pi clock offset {off:+.3f} s (trip {trip:.3f} s)")
        try:
            for at, ev in expand(sched.get("events", []), rng):
                while time.time() - start < at:
                    time.sleep(0.2)
                act = ev["action"]
                if act == "restart_server":
                    log_line(attack_log, event="action", action=act, cls=ev.get("class", "normal"), variant=ev.get("variant", ""))
                    stop(server, fs)
                    time.sleep(ev.get("down_s", 5))
                    server, fs = start_local("server", ["--verdict-log", str(out / "server_verdicts.jsonl")], out)
                    msg = "restarted"
                elif act in HOP_ACTIONS:
                    msg = hop_post(act, ev.get("body")).get("msg")
                    log_line(attack_log, event="action", action=act, cls=ev.get("class"), variant=ev.get("variant", ""),
                             body=ev.get("body"), msg=msg)
                elif act == "episode":   # marks an episode run elsewhere (e.g. by the attacker device)
                    log_line(attack_log, event="episode", cls=ev["class"], variant=ev.get("variant", ""),
                             start=start + at, end=start + at + ev["length_s"])
                    msg = "marked"
                else:
                    raise SystemExit(f"unknown action {act}")
                print(f"+{time.time() - start:7.1f}s {act}: {msg}")
            while time.time() - start < sched["duration_s"]:
                time.sleep(0.5)
        finally:
            ssh(args.pi, f"kill {pi_pid}", check=False)
            if att_pid:
                ssh(args.pi, f"kill {att_pid}", check=False)
                for name in (f"{sid}.attacks.jsonl", f"{sid}.attacks.log"):
                    subprocess.run(["scp", "-q", "-o", "BatchMode=yes", f"{args.pi}:{PI_DIR}/logs/{name}",
                                    str(out / name.replace(sid + ".", "pi_"))], check=False)
                src = out / "pi_attacks.jsonl"
                eps = [json.loads(l) for l in src.read_text(encoding="utf-8").splitlines() if l.strip()] if src.exists() else []
                (out / "attacker_log.jsonl").write_text("".join(json.dumps({**e, "hop_offset": off}) + "\n" for e in eps),
                                                        encoding="utf-8")
                print(f"Pi attack episodes: {len(eps)}")
            log_line(attack_log, event="node_stop", pi_pid=pi_pid)
            time.sleep(1)
            subprocess.run(["scp", "-q", "-o", "BatchMode=yes", f"{args.pi}:{PI_DIR}/logs/{sid}.log",
                            str(out / "node.log")], check=False)
            stop(hop, fh)
            stop(server, fs)
            if cap:
                cap.terminate()   # sudo passes the signal on to tcpdump
                try:
                    cap.wait(10)
                except subprocess.TimeoutExpired:
                    print("tcpdump did not stop; stop it by hand")
                capf.close()
            attack_log.close()

    if args.attacker_log:   # keep only episodes that overlap this session (clocks may differ by seconds)
        end = time.time()
        eps = [l for l in Path(args.attacker_log).read_text(encoding="utf-8").splitlines() if l.strip()]
        keep = [l for l in eps if json.loads(l).get("end", 0) > start - 120 and json.loads(l).get("start", 0) < end + 120]
        (out / "attacker_log.jsonl").write_text("\n".join(keep) + ("\n" if keep else ""), encoding="utf-8")
        print(f"attacker episodes copied: {len(keep)}")

    sheet = root / "sessions.csv"
    new = not sheet.exists()
    with open(sheet, "a", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=SHEET_COLS)
        if new:
            w.writeheader()
        w.writerow({"session_id": sid, "tag": args.tag, "scenario": sched["scenario"], "start": start,
                    "end": time.time(), "hop_ip": hop_ip, "hop_os": platform.platform(),
                    "attacker_ip": args.attacker_ip or ("pi" if args.pi_attacks else ""), "node_args": node_args, "seed": seed,
                    "schedule": sched_path.name, "notes": args.notes})
    print(f"done: {out}")


if __name__ == "__main__":
    main()
