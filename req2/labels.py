"""Req2 window labels. Ground truth comes from two places:

1. Hop-side attacks (tamper, replay, drop, delay): hop.py writes a note on every packet it attacked,
   so a window is labelled by the attack packets it really contains.
2. Attacks from the attacker device (floods, scans, spoofing): their episodes (start, end) come from
   the generator's own log, aligned to the hop clock.

Rules (plan 5.5, refined in plan v5):
- window holds attack packets of exactly one class          -> that class
- window overlaps an external episode for at least half of
  the shorter of (window, episode)                           -> that episode's class
- window touches an episode, its 15 s guard after the end,
  or holds attack packets of two classes                    -> None (left out of training and scoring)
- anything else                                              -> "normal"
"""
from pathlib import Path

from req2.features import read_jsonl

GUARD_S = 15.0   # node.py's own response timeout: recovery traffic after an attack is never called normal
NOTE_CLASS = {"TAMPERED": "tampering", "REPLAYED": "replay", "DROPPED": "drop_delay", "DELAYED": "drop_delay"}


def note_class(note):
    for key, cls in NOTE_CLASS.items():
        if note and note.startswith(key):
            return cls
    return None


def clock_offsets(session_dir, eps):
    """Attacker clock -> hop clock: per episode, first hop packet from the attacker IP after its start.
    Episodes the hop can't see (e.g. TCP scans) take the median offset of the others, else 0."""
    hop = sorted((r["t"], r.get("src", "").rsplit(":", 1)[0]) for r in read_jsonl(Path(session_dir) / "hop.jsonl")
                 if r.get("dir") == "node->server")
    offs = []
    for e in eps:
        if "hop_offset" in e:   # measured by the runner (attacker = the Pi, which shares the node's IP)
            offs.append(e["hop_offset"])
            continue
        seen = [t for t, ip in hop if ip == e.get("attacker_ip") and e["start"] - 30 <= t <= e["end"] + 30]
        offs.append(seen[0] - e["start"] if seen else None)
    known = sorted(o for o in offs if o is not None)
    med = known[len(known) // 2] if known else 0.0
    return [o if o is not None else med for o in offs]


def attacker_episodes(session_dir):
    """Episodes from the attacker device's log (copied into the session as attacker_log.jsonl), hop clock."""
    eps = [e for e in read_jsonl(Path(session_dir) / "attacker_log.jsonl") if e.get("event") == "episode"]
    return [(e["start"] + o, e["end"] + o, e["cls"]) for e, o in zip(eps, clock_offsets(session_dir, eps))]


def episodes(session_dir):
    """Spans [(start, end, class)] that make nearby windows ambiguous, plus the external episodes."""
    d = Path(session_dir)
    spans, external = [], []
    for e in read_jsonl(d / "attacks.jsonl"):
        if e.get("event") == "episode":
            external.append((e["start"], e["end"], e["cls"]))
            spans.append((e["start"], e["end"], e["cls"]))
    for s, e, c in attacker_episodes(d):
        external.append((s, e, c))
        spans.append((s, e, c))
    hop_attacks = [r["t"] for r in read_jsonl(d / "hop.jsonl") if note_class(r.get("note"))]
    acts = [e for e in read_jsonl(d / "attacks.jsonl")
            if e.get("event") == "action" and e.get("cls") and e["cls"] != "normal"]   # e.g. server restart is normal data
    for e in acts:   # an armed tamper hits the next request, up to one send interval (max 60 s) later;
        dur = float((e.get("body") or {}).get("seconds", 0))   # drop / delay stay on for body.seconds
        spans.append((e["t"], e["t"] + dur + 65.0, e["cls"]))
    return spans, external, hop_attacks


def label_windows(session_dir, window_ends, w):
    d = Path(session_dir)
    marks = sorted((r["t"], note_class(r.get("note"))) for r in read_jsonl(d / "hop.jsonl") if note_class(r.get("note")))
    spans, external, _ = episodes(d)
    labels = []
    for t in window_ends:
        lo = t - w
        inside = {c for (tm, c) in marks if lo < tm <= t}
        overlap_ext = {c for (s, e, c) in external if lo < e and t > s}
        if inside and overlap_ext - inside:
            labels.append(None)          # hop-side attack and an external episode of another class at once
            continue
        if len(inside) == 1:
            labels.append(inside.pop())
            continue
        if len(inside) > 1:
            labels.append(None)
            continue
        # external episode: the overlap covers at least half of the shorter of (window, episode)
        ext = {c for (s, e, c) in external if min(t, e) - max(lo, s) >= 0.5 * min(w, e - s)}
        if len(ext) > 1:
            labels.append(None)
            continue
        ext = list(ext)
        if ext:
            labels.append(ext[0])
            continue
        touching = any(lo < e + GUARD_S and t > s for (s, e, c) in spans)
        labels.append(None if touching else "normal")
    return labels
