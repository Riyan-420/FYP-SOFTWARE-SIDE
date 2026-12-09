"""Compact campaign (deadline version of plan 6): 10 sessions x 10 min, every session holds all 6 attack classes
in separate time slots with normal traffic between them. python -m req2.make_quick

Slots (seconds from session start; hop-side spans last 65 s + 15 s guard, so slots do not overlap):
  0-60 normal | 60 flood (Pi) | 130 scan (Pi) | 190 spoof (Pi) | 260 tamper | 360 replay | 460 drop | 520 delay
Strength and variant change per session; node settings rotate for normal variety (interval, jitter, re-key).
"""
import json
from pathlib import Path

OUT = Path(__file__).resolve().parent / "schedules" / "quick"
NODE = ["--interval 5", "--interval 5 --jitter 0.2", "--interval 5 --rekey-every 20", "--interval 5 --jitter 0.2 --buffer",
        "--interval 10 --jitter 0.2"]
FLOOD = ["fast", "udp", "low_rate", "pulsing", "random_low", "mimicry", "multi", "fast", "pulsing", "mimicry", "udp", "low_rate", "random_low", "multi", "pulsing"]
SCAN = ["tcp_fast", "udp_fast", "coap_probe", "tcp_slow", "tcp_fast", "coap_probe", "udp_fast", "tcp_slow", "tcp_fast", "coap_probe", "udp_fast", "tcp_slow", "coap_probe", "tcp_fast", "udp_fast"]
SPOOF = ["plaintext", "rogue"]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for i in range(15):
        p, d = (0.2, 0.5)[i % 2], (2000, 5000)[(i // 2) % 2]
        hop = {"scenario": f"Q-mixed-{i:02d}", "duration_s": 600, "node_args": NODE[i % len(NODE)], "events": [
            {"at": 260, "action": "tamper", "class": "tampering", "variant": "bitflip", "count": 1 + i % 3, "every": 12, "spread": 2},
            {"at": 360, "action": "replay_old" if i % 3 == 2 else "replay", "class": "replay",
             "variant": "old-session" if i % 3 == 2 else "same-session", "count": 1 + i % 2, "every": 12, "spread": 2},
            {"at": 460, "action": "drop", "class": "drop_delay", "variant": f"drop-p{p}", "body": {"p": p, "seconds": 40}},
            {"at": 510, "action": "delay", "class": "drop_delay", "variant": f"delay-{d}ms", "body": {"ms": d, "seconds": 40}}]}
        att = {"note": "Pi attacker, started with the hop session", "episodes": [
            {"wait": 60, "cls": "flood", "variant": FLOOD[i], "seconds": 30},
            {"wait": 40, "cls": "scan", "variant": SCAN[i], "seconds": 20},
            {"wait": 40, "cls": "spoof", "variant": SPOOF[i % 2], "seconds": 30}]}
        (OUT / f"Q-mixed-{i:02d}.json").write_text(json.dumps(hop, indent=1), encoding="utf-8")
        (OUT / f"attacker_Q-{i:02d}.json").write_text(json.dumps(att, indent=1), encoding="utf-8")
    print(f"quick schedules: {OUT}")


if __name__ == "__main__":
    main()
