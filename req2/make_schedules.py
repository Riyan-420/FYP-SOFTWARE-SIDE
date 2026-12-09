"""Write the campaign schedule files (plan D5, D7). python -m req2.make_schedules

Normal (30 min each): N1 steady 5 s, N2 intervals 10/30/60 s, N3 jitter, N4 frequent re-keys,
N5 outage + reconnect (with and without buffer), N6 server restart.
Hop-side attacks (10 min each): about 3 min of normal traffic first, then 1 or 2 episodes at different strengths.
Attacks from the attacker device (flood, scan, spoof) use a plain 10-minute hop session plus the attacker's
own schedule (attacker_<class>_<n>.json), run with req2.attacks on the other laptop.
"""
import json
import random
from pathlib import Path

OUT = Path(__file__).resolve().parent / "schedules" / "campaign"


def write(name, sched):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.json").write_text(json.dumps(sched, indent=1), encoding="utf-8")


def main():
    rng = random.Random(2026)
    normal = {
        "N1-steady5": "--interval 5",
        "N2-int10": "--interval 10", "N2-int30": "--interval 30", "N2-int60": "--interval 60",
        "N3-jitter": "--interval 5 --jitter 0.2",
        "N4-rekey": "--interval 5 --rekey-every 20",
        "N5-outage": "--interval 5 --jitter 0.2 --outage-every 600 --outage-s 90",
        "N5-outage-buffer": "--interval 5 --jitter 0.2 --buffer --outage-every 600 --outage-s 90",
    }
    for name, node in normal.items():
        write(name, {"scenario": name, "duration_s": 1800, "node_args": node, "events": []})
    write("N6-restart", {"scenario": "N6-restart", "duration_s": 1800, "node_args": "--interval 5 --jitter 0.2",
                         "events": [{"at": a, "action": "restart_server", "class": "normal", "variant": "server-restart",
                                     "down_s": d} for a, d in ((540, 5), (1260, 20))]})
    node_mix = ["--interval 5", "--interval 5 --jitter 0.2", "--interval 10 --jitter 0.2", "--interval 5 --rekey-every 20"]
    for i in range(10):
        node = node_mix[i % len(node_mix)]
        k1, k2 = rng.choice([1, 2, 3]), rng.choice([3, 5])
        write(f"A-tamper-{i:02d}", {"scenario": "A-tampering", "duration_s": 600, "node_args": node, "events": [
            {"at": 180, "action": "tamper", "class": "tampering", "variant": f"bitflip-k{k1}", "count": k1, "every": 25, "spread": 5},
            {"at": 400, "action": "tamper", "class": "tampering", "variant": f"bitflip-k{k2}", "count": k2, "every": 15, "spread": 4}]})
        write(f"A-replay-{i:02d}", {"scenario": "A-replay", "duration_s": 600, "node_args": node, "events": [
            {"at": 180, "action": "replay", "class": "replay", "variant": "same-session", "count": rng.choice([1, 3]), "every": 30, "spread": 8},
            {"at": 400, "action": "replay_old" if i % 2 else "replay", "class": "replay",
             "variant": "old-session" if i % 2 else "same-session", "count": rng.choice([2, 4]), "every": 20, "spread": 5}]})
        p, d = rng.choice([0.05, 0.2, 0.5]), rng.choice([500, 2000, 5000])
        write(f"A-dropdelay-{i:02d}", {"scenario": "A-drop_delay", "duration_s": 600, "node_args": node, "events": [
            {"at": 180, "action": "drop", "class": "drop_delay", "variant": f"drop-p{p}", "body": {"p": p, "seconds": 150}},
            {"at": 400, "action": "delay", "class": "drop_delay", "variant": f"delay-{d}ms", "body": {"ms": d, "seconds": 150}}]})
        write(f"A-external-{i:02d}", {"scenario": "A-external", "duration_s": 600, "node_args": node, "events": []})
    for cls, variants in (("flood", ["fast", "udp", "low_rate", "pulsing", "random_low", "mimicry", "multi"]),
                          ("scan", ["tcp_fast", "tcp_slow", "udp_fast", "coap_probe"]),
                          ("spoof", ["plaintext", "rogue"])):
        for i in range(10):
            v1, v2 = variants[i % len(variants)], variants[(i + 3) % len(variants)]
            eps = [{"wait": 180, "cls": cls, "variant": v1, "seconds": 60 if cls != "spoof" else 120},
                   {"wait": 120, "cls": cls, "variant": v2, "seconds": 60 if cls != "spoof" else 120}]
            write(f"attacker_{cls}_{i:02d}", {"note": "run on the attacker laptop at the start of an A-external hop session",
                                              "episodes": eps})
    print(f"schedules written to {OUT}: {len(list(OUT.glob('*.json')))}")


if __name__ == "__main__":
    main()
