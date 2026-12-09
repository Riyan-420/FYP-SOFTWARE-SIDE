"""Small runnable checks for the Req2 parsers and labels. Run: python -m req2.test_req2"""
import json
import tempfile
from pathlib import Path

from req2.features import Annotator, session_windows
from req2.labels import label_windows


def pkt(t, mid, seq, kid="37", note="", d="node->server", token="aa", code="0.02", src="192.168.1.114:40000"):
    return {"t": t, "dir": d, "src": src, "bytes": 204, "valid": True, "type": "CON", "code": code, "mid": mid,
            "token": token, "options": ["OSCORE"] if d == "node->server" else [], "oscore": {"seq": seq, "kid": kid},
            "payload_bytes": 190, "note": note}


def test_annotator():
    a = Annotator()
    x = a.add(pkt(0, 1, 5))
    assert not x["replay"] and x["new_kid"] and x["new_ip"]
    assert a.add(pkt(1, 1, 5))["retx"] and not a.add(pkt(1.5, 1, 5))["replay"]   # retransmit is not a replay
    assert a.add(pkt(2, 99, 5))["replay"]                                        # same seq, new message ID
    assert a.add(pkt(3, 2, 9))["seq_gap"] == 3                                   # 6, 7, 8 missing
    rk = pkt(4, 7, 0, token="b1")
    rk["options"] = ["OSCORE", "21"]                                             # re-key: same kid, seq restarts
    assert not a.add(rk)["replay"] and not a.add(pkt(5, 8, 5, token="b2"))["replay"]         # (37, 5) again, but a new session
    assert a.add(pkt(6, 9, 2, token="b3"))["seq_back"]                                        # older than this session's newest
    r = a.add(pkt(3.01, 2, None, d="server->node", code="2.04", token="aa"))
    assert abs(r["rtt"] - 0.01) < 1e-6 and not r["err4"]


def test_windows_and_labels():
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        recs = [pkt(100 + 5 * i, i, i) for i in range(40)]
        recs.append(pkt(152, 500, 3, note="REPLAYED by hop (old request, new message ID)"))
        recs.sort(key=lambda r: r["t"])
        (d / "hop.jsonl").write_text("\n".join(json.dumps(r) for r in recs), encoding="utf-8")
        (d / "attacks.jsonl").write_text(json.dumps({"t": 151.0, "event": "action", "action": "replay", "cls": "replay"}),
                                         encoding="utf-8")
        rows = session_windows(d, 10)
        labels = label_windows(d, [r["t"] for r in rows], 10)
        by_t = {round(r["t"]): (r, lab) for r, lab in zip(rows, labels)}
        assert by_t[155][1] == "replay" and by_t[155][0]["n_replay"] == 1
        assert by_t[120][1] == "normal" and by_t[120][0]["n_replay"] == 0
        assert by_t[240][1] is None          # inside the 65 s span + 15 s guard after the action, no attack packet
        assert by_t[270][1] == "normal"


def test_drop_span():
    """A drop lasting 150 s keeps windows inside it out of 'normal'."""
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        recs = [pkt(100 + 5 * i, i, i) for i in range(80)]
        recs.append({"t": 160.0, "dir": "link-attack", "src": "x:1", "bytes": 204, "note": "DROPPED on the link before the hop"})
        recs.sort(key=lambda r: r["t"])
        (d / "hop.jsonl").write_text("\n".join(json.dumps(r) for r in recs), encoding="utf-8")
        (d / "attacks.jsonl").write_text(json.dumps({"t": 150.0, "event": "action", "action": "drop", "cls": "drop_delay",
                                                     "body": {"p": 0.2, "seconds": 150}}), encoding="utf-8")
        rows = session_windows(d, 10)
        lab = dict(zip([round(r["t"]) for r in rows], label_windows(d, [r["t"] for r in rows], 10)))
        assert lab[165] == "drop_delay" and lab[250] is None and lab[380] is None and lab[400] == "normal"


def test_measured_offset():
    """Attacker = the Pi: the runner's measured offset is used, not the node's packets from the same IP."""
    from req2.labels import attacker_episodes
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "hop.jsonl").write_text(json.dumps(pkt(100, 1, 1)), encoding="utf-8")
        ep = {"event": "episode", "cls": "flooding", "start": 50.0, "end": 110.0, "attacker_ip": "x", "hop_offset": 2.5}
        (d / "attacker_log.jsonl").write_text(json.dumps(ep), encoding="utf-8")
        assert attacker_episodes(d) == [(52.5, 112.5, "flooding")]


def test_short_episode():
    """A 5 s scan wholly inside a 10 s window labels it; a window holding only part of it stays out."""
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "hop.jsonl").write_text("\n".join(json.dumps(pkt(100 + 5 * i, i, i)) for i in range(40)), encoding="utf-8")
        ep = {"event": "episode", "cls": "scanning", "start": 152.0, "end": 157.0, "attacker_ip": "x", "hop_offset": 0.0}
        (d / "attacker_log.jsonl").write_text(json.dumps(ep), encoding="utf-8")
        lab = dict(zip([158, 155, 153], label_windows(d, [158.0, 155.0, 153.0], 10)))
        assert lab[158] == "scanning" and lab[155] == "scanning" and lab[153] is None   # 3 s and 1 s of a 5 s scan


if __name__ == "__main__":
    test_annotator()
    test_windows_and_labels()
    test_drop_span()
    test_measured_offset()
    test_short_episode()
    print("req2 checks: OK")
