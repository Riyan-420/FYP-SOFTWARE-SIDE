"""Req2 shared features: the same code builds training windows and live windows.

Step 1, Annotator: reads hop log records one by one, in time order, and adds per-packet flags that
need memory of the session (replayed OSCORE sequence numbers, new key IDs, sequence gaps, retransmits,
new senders, request/reply matching). It is streaming, so the live detector feeds it the same way.

Step 2, window_features(): turns the annotated packets inside one window (t - W, t] into one row of
numbers. Identifiers (IPs, ports, message IDs, tokens, key IDs, timestamps) are never features:
only counts, shares and statistics derived from them.

Full-data extras come from the server's verdict log (comparison only, never used live).
"""
import json
import math
from pathlib import Path

import numpy as np

REQ, REPLY = "node->server", "server->node"


def read_jsonl(path):
    path = Path(path)
    if not path.exists():
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass   # a half-written last line when a process was stopped
    return out


class Annotator:
    """Streaming per-packet flags. Feed hop records in time order with add()."""

    def __init__(self, retx_window_s=60.0):
        self.retx_window_s = retx_window_s
        # OSCORE key IDs are reused across EDHOC sessions and seq restarts at 0, so memory is per (kid, epoch);
        # a new epoch starts when the hop sees the EDHOC option (21) on the first OSCORE request of a session
        self.epoch = {}           # kid -> handshake count
        self.seen_pair = {}       # (kid, epoch, seq) -> mid of the first packet carrying it
        self.last_seq = {}        # (kid, epoch) -> highest seq seen
        self.seen_kid = set()
        self.seen_ip = set()
        self.recent_mid = {}      # (src, mid) -> time
        self.open_tokens = {}     # token -> request time

    def add(self, r):
        if r.get("dir") not in (REQ, REPLY):
            return {"t": r["t"], "dir": r.get("dir"), "note": r.get("note", "")}   # ground-truth only lines
        a = {"t": r["t"], "dir": r.get("dir"), "bytes": r.get("bytes", 0), "valid": bool(r.get("valid")),
             "note": r.get("note", "")}
        if a["dir"] == REQ:
            src = r.get("src", "")
            ip = src.rsplit(":", 1)[0]
            a["new_ip"] = ip not in self.seen_ip
            self.seen_ip.add(ip)
            opts = r.get("options") or []
            a["type"] = r.get("type")
            code = r.get("code", "")
            a["is_req"] = a["valid"] and code.startswith("0.") and code != "0.00"
            a["oscore"] = "OSCORE" in opts
            a["edhoc"] = a["valid"] and ("21" in opts or (code == "0.02" and not a["oscore"] and opts.count("Uri-Path") == 2))
            a["plain_req"] = a["is_req"] and not a["oscore"] and not a["edhoc"]
            mid = r.get("mid")
            key = (src, mid)
            a["retx"] = a["valid"] and key in self.recent_mid and r["t"] - self.recent_mid[key] < self.retx_window_s
            if a["valid"]:
                self.recent_mid[key] = r["t"]
                if len(self.recent_mid) > 50000:   # keep memory bounded under floods
                    cut = r["t"] - self.retx_window_s
                    self.recent_mid = {k: v for k, v in self.recent_mid.items() if v >= cut}
            a["replay"] = a["new_kid"] = a["seq_back"] = False
            a["seq_gap"] = 0
            osc = r.get("oscore") or {}
            kid, seq = osc.get("kid"), osc.get("seq")
            if kid is not None:
                a["new_kid"] = kid not in self.seen_kid
                self.seen_kid.add(kid)
            if kid is not None and "21" in opts:
                self.epoch[kid] = self.epoch.get(kid, 0) + 1          # fresh handshake: new session for this kid
            if kid is not None and seq is not None:
                ek = (kid, self.epoch.get(kid, 0))
                pair = ek + (seq,)
                if pair in self.seen_pair:
                    a["replay"] = self.seen_pair[pair] != mid    # same pair in this session, new message ID
                else:
                    self.seen_pair[pair] = mid
                    last = self.last_seq.get(ek)
                    if last is not None and seq > last + 1:
                        a["seq_gap"] = seq - last - 1
                    if last is not None and seq < last:
                        a["seq_back"] = True                     # older than this session's newest: stale/old packet
                    if last is None or seq > last:
                        self.last_seq[ek] = seq
            tok = r.get("token")
            if a["is_req"] and tok:
                self.open_tokens[tok] = r["t"]
                if len(self.open_tokens) > 50000:
                    self.open_tokens = dict(list(self.open_tokens.items())[-10000:])
        else:
            code = r.get("code", "") or ""
            a["err4"] = code.startswith("4.")
            a["err5"] = code.startswith("5.")
            t0 = self.open_tokens.pop(r.get("token"), None) if r.get("token") else None
            a["rtt"] = r["t"] - t0 if t0 is not None else math.nan
        return a


def annotate(records):
    ann = Annotator()
    return [ann.add(r) for r in sorted(records, key=lambda r: r["t"])]


TRAFFIC_FEATURES = [
    "n_pkts", "pkt_rate", "byte_rate", "max_pkts_1s", "n_new_ip",
    "gap_mean", "gap_std", "gap_min", "size_mean", "size_std", "size_min", "size_max",
    "share_con", "share_non", "share_ack_rst", "share_not_coap", "share_plain_req", "n_edhoc",
    "n_retx", "n_replies", "reply_ratio", "n_err4", "n_err5", "rtt_mean", "rtt_max",
    "n_replay", "seq_gap_sum", "n_new_kid", "n_seq_back",
]
FULL_EXTRA_FEATURES = [
    "v_accepted", "v_tampered", "v_replayed", "v_undecodable", "v_unprotected", "v_no_session",
    "v_echo", "v_edhoc_ok", "v_edhoc_fail", "app_seq_gap", "ts_delay_mean", "ts_delay_max", "plain_bytes_mean",
]
VERDICT_COL = {"accepted": "v_accepted", "tamper": "v_tampered", "replay": "v_replayed", "decode": "v_undecodable",
               "plain": "v_unprotected", "no-session": "v_no_session", "echo": "v_echo", "edhoc": "v_edhoc_ok",
               "edhoc-fail": "v_edhoc_fail"}


def _stats(x):
    if len(x) == 0:
        return 0.0, 0.0, 0.0, 0.0
    return float(np.mean(x)), float(np.std(x)), float(np.min(x)), float(np.max(x))


def window_features(req, rep, t_end, w):
    """One window (t_end - w, t_end]. req/rep: lists of annotated request-side / reply-side packets in it."""
    f = {}
    n = len(req)
    times = np.array([p["t"] for p in req])
    sizes = np.array([p["bytes"] for p in req], dtype=float)
    f["n_pkts"] = n
    f["pkt_rate"] = n / w
    f["byte_rate"] = float(sizes.sum()) / w
    f["max_pkts_1s"] = int(np.bincount(np.floor(t_end - times).astype(int)).max()) if n else 0
    f["n_new_ip"] = sum(p["new_ip"] for p in req)
    gaps = np.diff(times) if n > 1 else np.array([])
    g = _stats(gaps)
    f["gap_mean"], f["gap_std"], f["gap_min"] = (g[0], g[1], g[2]) if len(gaps) else (w, 0.0, w)
    f["size_mean"], f["size_std"], f["size_min"], f["size_max"] = _stats(sizes)
    valid = [p for p in req if p["valid"]]
    nv = max(1, len(valid))
    f["share_con"] = sum(p["type"] == "CON" for p in valid) / nv
    f["share_non"] = sum(p["type"] == "NON" for p in valid) / nv
    f["share_ack_rst"] = sum(p["type"] in ("ACK", "RST") for p in valid) / nv
    f["share_not_coap"] = (n - len(valid)) / max(1, n)
    nreq = sum(p.get("is_req", False) for p in req)
    f["share_plain_req"] = sum(p.get("plain_req", False) for p in req) / max(1, nreq)
    f["n_edhoc"] = sum(p.get("edhoc", False) for p in req)
    f["n_retx"] = sum(p.get("retx", False) for p in req)
    f["n_replies"] = len(rep)
    f["reply_ratio"] = len(rep) / nreq if nreq else 1.0
    f["n_err4"] = sum(p["err4"] for p in rep)
    f["n_err5"] = sum(p["err5"] for p in rep)
    rtts = np.array([p["rtt"] for p in rep if not math.isnan(p["rtt"])])
    f["rtt_mean"] = float(rtts.mean()) if len(rtts) else 0.0
    f["rtt_max"] = float(rtts.max()) if len(rtts) else 0.0
    f["n_replay"] = sum(p.get("replay", False) for p in req)
    f["seq_gap_sum"] = sum(p.get("seq_gap", 0) for p in req)
    f["n_new_kid"] = sum(p.get("new_kid", False) for p in req)
    f["n_seq_back"] = sum(p.get("seq_back", False) for p in req)
    return f


def annotate_verdicts(verdicts):
    """Streaming pass over server verdicts (time order): adds 'app_gap' = missing reading seq numbers."""
    last = None
    out = []
    for v in sorted(verdicts, key=lambda v: v["t"]):
        v = dict(v, app_gap=0)
        seq = v.get("seq")
        if v.get("verdict") == "accepted" and isinstance(seq, int):
            if last is not None and seq > last + 1:
                v["app_gap"] = seq - last - 1
            if last is None or seq > last:
                last = seq
        out.append(v)
    return out


def verdict_features(verdicts):
    """Full-data extras for one window, from annotated server verdicts inside it."""
    f = {c: 0 for c in FULL_EXTRA_FEATURES}
    delays, plain = [], []
    for v in verdicts:
        col = VERDICT_COL.get(v.get("verdict"))
        if col:
            f[col] += 1
        f["app_seq_gap"] += v.get("app_gap", 0)
        if v.get("verdict") == "accepted":
            if isinstance(v.get("ts"), (int, float)):
                delays.append(v["t"] - v["ts"])
            plain.append(v.get("plain_bytes") or 0)
    f["ts_delay_mean"] = float(np.mean(delays)) if delays else 0.0
    f["ts_delay_max"] = float(np.max(delays)) if delays else 0.0
    f["plain_bytes_mean"] = float(np.mean(plain)) if plain else 0.0
    return f


def session_windows(session_dir, w, step=1.0):
    """All windows of one recorded session -> list of dicts (window end time 't', features...)."""
    d = Path(session_dir)
    pk = annotate(read_jsonl(d / "hop.jsonl"))
    verdicts = annotate_verdicts(read_jsonl(d / "server_verdicts.jsonl"))
    if not pk:
        return []
    req = [p for p in pk if p["dir"] == REQ]
    rep = [p for p in pk if p["dir"] == REPLY]
    rt = np.array([p["t"] for p in req])
    pt = np.array([p["t"] for p in rep])
    vt = np.array([v["t"] for v in verdicts])
    from req2.capture import CAPTURE_FEATURES, capture_features, parse_tcpdump
    cap = sorted(parse_tcpdump(d / "capture.txt"), key=lambda c: c["t"]) if (d / "capture.txt").exists() else None
    ct = np.array([c["t"] for c in cap]) if cap else np.array([])
    t, t1 = pk[0]["t"] + w, pk[-1]["t"]
    rows = []
    while t <= t1 + 1e-9:
        a, b = np.searchsorted(rt, t - w, "right"), np.searchsorted(rt, t, "right")
        c, e = np.searchsorted(pt, t - w, "right"), np.searchsorted(pt, t, "right")
        g, h = np.searchsorted(vt, t - w, "right"), np.searchsorted(vt, t, "right")
        row = {"t": t, "w": w}
        row.update(window_features(req[a:b], rep[c:e], t, w))
        row.update(verdict_features(verdicts[g:h]))
        if cap is not None:
            i, j = np.searchsorted(ct, t - w, "right"), np.searchsorted(ct, t, "right")
            row.update(capture_features(cap[i:j]))
        else:
            row.update({c: 0 for c in CAPTURE_FEATURES})
        row["has_capture"] = cap is not None
        rows.append(row)
        t += step
    return rows
