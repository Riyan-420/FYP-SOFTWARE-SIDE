"""Req2 dataset: recorded sessions -> labelled window tables, session split, integrity scan.

  python -m req2.dataset --data-dir "/Volumes/X10 Pro/FYP/req2-data" --tag dryrun --windows 5 10 30
Writes <data-dir>/tables/windows_w<W>_<tag>.csv.gz and prints the integrity report.
"""
import argparse
import csv
import math
import random
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

from req2.common import data_dir
from req2.features import FULL_EXTRA_FEATURES, TRAFFIC_FEATURES, read_jsonl, session_windows
from req2.labels import attacker_episodes, clock_offsets, label_windows, note_class


def sessions(root, tag):
    with open(root / "sessions.csv", encoding="utf-8", newline="") as f:
        return [r for r in csv.DictReader(f) if tag in ("all", r["tag"]) and (root / "sessions" / r["session_id"]).is_dir()]


def session_class(sdir):
    """The attack class a session is about (for a stratified split): the most common attack label, else normal."""
    marks = Counter(note_class(r.get("note")) for r in read_jsonl(sdir / "hop.jsonl") if note_class(r.get("note")))
    for s, e, c in attacker_episodes(sdir):
        marks[c] += 10
    if len(marks) >= 3:
        return "mixed"          # quick campaign: every session holds all classes, so they split as one group
    return marks.most_common(1)[0][0] if marks else "normal"


def assign_splits(rows, seed=7, frac=(0.6, 0.2, 0.2), test_n=None, val_n=None):
    """Split by session, 60/20/20 inside each session class. Small groups: first to train, then val, then test.
    test_n / val_n force exact counts per class (deadline campaign: one 'mixed' group, 5 test + 2 val)."""
    by_cls = defaultdict(list)
    for r in rows:
        by_cls[r["session_class"]].append(r["session_id"])
    out, rng = {}, random.Random(seed)
    for cls, ids in sorted(by_cls.items()):
        ids = sorted(ids)
        rng.shuffle(ids)
        n = len(ids)
        if test_n is not None:
            n_test = min(test_n, max(0, n - 1))
            n_val = min(val_n if val_n is not None else 0, max(0, n - n_test - 1))
        else:
            n_val = max(1, round(n * frac[1])) if n >= 3 else 0
            n_test = max(1, round(n * frac[2])) if n >= 3 else 0
        for i, sid in enumerate(ids):
            out[sid] = "train" if i < n - n_val - n_test else ("val" if i < n - n_test else "test")
    return out


def build(root, tag, windows, test_n=None, val_n=None):
    meta = []
    tables = {w: [] for w in windows}
    for s in sessions(root, tag):
        sdir = root / "sessions" / s["session_id"]
        meta.append({"session_id": s["session_id"], "scenario": s["scenario"], "session_class": session_class(sdir)})
        for w in windows:
            rows = session_windows(sdir, w)
            labels = label_windows(sdir, [r["t"] for r in rows], w)
            for r, lab in zip(rows, labels):
                r.update(session_id=s["session_id"], scenario=s["scenario"], label=lab)
            tables[w].extend(rows)
    split = assign_splits(meta, test_n=test_n, val_n=val_n)
    out = {}
    for w in windows:
        df = pd.DataFrame(tables[w])
        if len(df):
            df["split"] = df["session_id"].map(split)
        out[w] = df
    return out, meta, split


def integrity(df, root, meta):
    """Plan 5.6 checks. Returns (errors, warnings, info lines)."""
    errs, warns, info = [], [], []
    feats = TRAFFIC_FEATURES + FULL_EXTRA_FEATURES
    if df.empty:
        return ["no windows"], warns, info
    per = df.groupby("session_id")["split"].nunique()
    if (per > 1).any():
        errs.append(f"sessions in two splits: {list(per[per > 1].index)}")
    lab = df[df["label"].notna()]
    info.append("windows per split x class:\n" + pd.crosstab(lab["label"], lab["split"]).to_string())
    info.append(f"left out (ambiguous): {df['label'].isna().sum()} of {len(df)}")
    for cls in lab["label"].unique():
        missing = {"train", "val", "test"} - set(lab.loc[lab["label"] == cls, "split"])
        if missing:
            warns.append(f"class {cls} missing from {sorted(missing)}")
    x = df[feats].to_numpy(dtype=float)
    if not np.isfinite(x).all():
        bad = [f for f in feats if not np.isfinite(df[f].to_numpy(dtype=float)).all()]
        errs.append(f"missing or infinite values in {bad}")
    const = [f for f in feats if df[f].nunique() <= 1]
    if const:
        warns.append(f"constant features (no information yet): {const}")
    stats = lab.groupby("label")[["n_pkts", "size_mean", "n_replay", "seq_gap_sum", "n_err4", "share_plain_req"]].mean()
    info.append("per-class means (selected features):\n" + stats.round(3).to_string())
    for m in meta:   # every attack episode must contain attack packets
        sdir = root / "sessions" / m["session_id"]
        acts = [e for e in read_jsonl(sdir / "attacks.jsonl") if e.get("event") == "action" and e.get("cls") not in (None, "normal")]
        marks = [r for r in read_jsonl(sdir / "hop.jsonl") if note_class(r.get("note"))]
        if acts and not marks:
            errs.append(f"{m['session_id']}: hop actions logged but no attacked packet seen")
        eps = [e for e in read_jsonl(sdir / "attacker_log.jsonl") if e.get("event") == "episode"]
        for e, o in zip(eps, clock_offsets(sdir, eps)):
            if e.get("sent", 0) == 0:
                errs.append(f"{m['session_id']}: episode {e['cls']}/{e['variant']} sent 0 packets")
            if abs(o) > 2.0:
                warns.append(f"{m['session_id']}: clock offset {o:+.2f} s for {e['cls']}/{e['variant']}")
    return errs, warns, info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir")
    ap.add_argument("--tag", default="campaign")
    ap.add_argument("--windows", type=float, nargs="+", default=[5, 10, 30])
    ap.add_argument("--test-n", type=int, default=None, help="force this many test sessions per class (else 20%%)")
    ap.add_argument("--val-n", type=int, default=None, help="force this many val sessions per class")
    args = ap.parse_args()
    root = data_dir(args.data_dir)
    tables, meta, split = build(root, args.tag, args.windows, test_n=args.test_n, val_n=args.val_n)
    (root / "tables").mkdir(exist_ok=True)
    print(f"sessions: {len(meta)}  split: {Counter(split.values())}")
    for w, df in tables.items():
        path = root / "tables" / f"windows_w{w:g}_{args.tag}.csv.gz"
        df.to_csv(path, index=False)
        errs, warns, info = integrity(df, root, meta)
        print(f"\n== window {w:g} s: {len(df)} rows -> {path.name}")
        for i in info:
            print(i)
        for wv in warns:
            print("WARN ", wv)
        for e in errs:
            print("ERROR", e)
        print("integrity:", "FAIL" if errs else "OK (no errors)")


if __name__ == "__main__":
    main()
