"""Run the whole Phase 6 campaign, one session after another (plan 6). python -m req2.campaign --data-dir <folder>

- Order is round-robin over scenario groups, so stopping early still leaves every class with data.
- Sessions already in sessions.csv (tag campaign, same schedule + attacker schedule) are skipped: safe to restart.
- External attacks (flood, scan, spoof) run on the Pi as attacker (plan v5 point 13).
- Every session records packet capture (--capture), so all windows have the same features.
- Between sessions: wait while the Pi is above 65 C.
"""
import argparse
import csv
import subprocess
import sys
import time
from pathlib import Path

from req2.common import data_dir

SCHED = Path(__file__).resolve().parent / "schedules" / "campaign"
COOL_C = 65.0


QUICK = Path(__file__).resolve().parent / "schedules" / "quick"


def plan(quick=False):
    """[(name, hop schedule, attacker schedule or None)] in round-robin order."""
    if quick:   # deadline version: 10 mixed sessions (req2.make_quick)
        return [(p.stem, p, QUICK / f"attacker_Q-{p.stem[-2:]}.json") for p in sorted(QUICK.glob("Q-mixed-*.json"))]
    groups = [[(p.stem, p, None) for p in sorted(SCHED.glob("N*.json"))]]
    for kind in ("tamper", "replay", "dropdelay"):
        groups.append([(p.stem, p, None) for p in sorted(SCHED.glob(f"A-{kind}-*.json"))])
    for cls in ("flood", "scan", "spoof"):
        groups.append([(f"{a.stem}", SCHED / f"A-external-{a.stem[-2:]}.json", a)
                       for a in sorted(SCHED.glob(f"attacker_{cls}_*.json"))])
    out = []
    for i in range(max(len(g) for g in groups)):
        out += [g[i] for g in groups if i < len(g)]
    return out


def done(root):
    sheet = root / "sessions.csv"
    if not sheet.exists():
        return set()
    with open(sheet, encoding="utf-8", newline="") as f:
        return {r["notes"].split("campaign:", 1)[1].split()[0] for r in csv.DictReader(f)
                if r["tag"] == "campaign" and "campaign:" in r.get("notes", "")}


def pi_temp(pi):
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", pi, "vcgencmd measure_temp"],
                       capture_output=True, text=True, timeout=30)
    try:
        return float(r.stdout.strip().split("=")[1].split("'")[0])
    except (IndexError, ValueError):
        return None


def main():
    ap = argparse.ArgumentParser(description="Req2 campaign driver")
    ap.add_argument("--data-dir")
    ap.add_argument("--pi", default="mehfooz-node")
    ap.add_argument("--capture", default="en0", help="interface for tcpdump ('' to record without capture)")
    ap.add_argument("--quick", action="store_true", help="compact campaign: 10 mixed sessions of 10 min")
    ap.add_argument("--limit", type=int, default=0, help="stop after this many sessions (0 = all)")
    args = ap.parse_args()
    root = data_dir(args.data_dir)
    todo = [s for s in plan(args.quick) if s[0] not in done(root)]
    print(f"campaign: {len(plan(args.quick))} sessions, {len(todo)} to go")
    for k, (name, hop_sched, att_sched) in enumerate(todo[: args.limit or None], 1):
        while True:
            t = pi_temp(args.pi)
            if t is None:
                print("Pi not answering; retry in 60 s", flush=True)
            elif t > COOL_C:
                print(f"Pi at {t:.1f} C; cooling, retry in 60 s", flush=True)
            else:
                break
            time.sleep(60)
        cmd = [sys.executable, "-u", "-m", "req2.runner", "--schedule", str(hop_sched), "--tag", "campaign",
               "--pi", args.pi, "--notes", f"campaign:{name}"]
        if args.data_dir:
            cmd += ["--data-dir", args.data_dir]
        if args.capture:
            cmd += ["--capture", args.capture]
        if att_sched:
            cmd += ["--pi-attacks", str(att_sched)]
        print(f"[{time.strftime('%H:%M')}] {k}/{len(todo)} {name}", flush=True)
        r = subprocess.run(cmd, cwd=Path(__file__).resolve().parent.parent)
        if r.returncode:
            print(f"session {name} failed (exit {r.returncode}); retry once after 60 s", flush=True)
            time.sleep(60)
            if subprocess.run(cmd, cwd=Path(__file__).resolve().parent.parent).returncode:
                sys.exit(f"session {name} failed twice: stopping the campaign")
    print("campaign finished")


if __name__ == "__main__":
    main()
