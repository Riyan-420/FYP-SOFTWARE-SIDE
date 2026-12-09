"""Req2 training and selection (plan sections 7, 8 and D8, D10).

  python -m req2.train --data-dir ... --tag campaign              # tune + validate, test untouched
  python -m req2.train --data-dir ... --tag campaign --final      # also scores the test split ONCE, saves the winner

Steps: for each window W and feature set (traffic / full): tune RF and LightGBM with session-grouped CV on
train, fit the rule baseline; score on validation (macro-F1 and false alarms on normal windows). The winner
is chosen on validation, traffic-only features (the live detector only has those). Isolation forest runs the
leave-one-attack-out exam on validation.
"""
import argparse
import itertools
import json
import platform
import time
from importlib.metadata import version
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import GroupKFold

from req2.capture import CAPTURE_FEATURES
from req2.common import data_dir
from req2.features import FULL_EXTRA_FEATURES, TRAFFIC_FEATURES
from req2.models import BUDGET, NORMAL, IForest, RuleBaseline, TreeModel, fpr

GRID = {
    "rf": [{"n_estimators": 200, "max_depth": d, "min_samples_leaf": l} for d, l in itertools.product([None, 12], [1, 3])],
    "lgbm": [{"n_estimators": n, "num_leaves": nl, "learning_rate": 0.05} for n, nl in itertools.product([200, 400], [15, 31])],
}
SEEDS = [0, 1, 2, 3, 4]
LIBS = ["scikit-learn", "lightgbm", "numpy", "scipy", "pandas"]


def macro_f1(y, pred, classes):
    return float(f1_score(y, pred, labels=classes, average="macro", zero_division=0))


def cv_score(kind, feats, params, tr, classes):
    g = tr["session_id"].to_numpy()
    k = min(5, len(set(g)))
    if k < 2:
        return float("nan")
    scores = []
    for a, b in GroupKFold(n_splits=k).split(tr, tr["label"], g):
        m = TreeModel(kind, feats, params, alarm_line=False).fit(tr.iloc[a].reset_index(drop=True))
        part = tr.iloc[b].reset_index(drop=True)
        scores.append(macro_f1(part["label"].to_numpy(), m.predict(part), classes))
    return float(np.mean(scores))


def evaluate(model_fn, tr, ev, classes):
    """Fit with several seeds, report mean and spread of macro-F1 and false alarms on ev."""
    f1s, fprs, last = [], [], None
    for seed in SEEDS:
        m = model_fn(seed).fit(tr)
        pred = m.predict(ev)
        f1s.append(macro_f1(ev["label"].to_numpy(), pred, classes))
        fprs.append(fpr(pred, ev["label"].to_numpy()))
        last = (m, pred)
    return {"macro_f1": float(np.mean(f1s)), "macro_f1_sd": float(np.std(f1s)),
            "fpr": float(np.mean(fprs)), "fpr_sd": float(np.std(fprs))}, last


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir")
    ap.add_argument("--tag", default="campaign")
    ap.add_argument("--windows", type=float, nargs="+", default=[5, 10, 30])
    ap.add_argument("--final", action="store_true", help="score the test split once and save the winner")
    args = ap.parse_args()
    root = data_dir(args.data_dir)
    out_dir = root / "results"
    out_dir.mkdir(exist_ok=True)
    results, best = [], None
    for w in args.windows:
        df = pd.read_csv(root / "tables" / f"windows_w{w:g}_{args.tag}.csv.gz")
        df = df[df["label"].notna()].reset_index(drop=True)
        tr = df[df["split"] == "train"].reset_index(drop=True)
        va = df[df["split"] == "val"].reset_index(drop=True)
        classes = sorted(df["label"].unique())
        has_cap = bool(df.get("has_capture", pd.Series([False])).all())
        traffic = TRAFFIC_FEATURES + (CAPTURE_FEATURES if has_cap else [])
        sets = [("traffic", traffic), ("full", traffic + FULL_EXTRA_FEATURES)]
        if has_cap:
            sets.append(("nocap", TRAFFIC_FEATURES))   # D13: what a Windows hop without capture would see
        for fs_name, feats in sets:
            rb = RuleBaseline(feats).fit(tr)
            pred = rb.predict(va)
            results.append({"w": w, "features": fs_name, "model": "rules", "params": {},
                            "macro_f1": macro_f1(va["label"].to_numpy(), pred, classes), "macro_f1_sd": 0.0,
                            "fpr": fpr(pred, va["label"].to_numpy()), "fpr_sd": 0.0})
            for kind in ("rf", "lgbm"):
                cvs = [(cv_score(kind, feats, p, tr, classes), i) for i, p in enumerate(GRID[kind])]
                params = GRID[kind][max(cvs, key=lambda x: (np.nan_to_num(x[0], nan=-1), -x[1]))[1]]
                r, _ = evaluate(lambda s: TreeModel(kind, feats, params, seed=s), tr, va, classes)
                results.append({"w": w, "features": fs_name, "model": kind, "params": params, **r})
            print(pd.DataFrame([x for x in results if x["w"] == w and x["features"] == fs_name])
                  [["w", "features", "model", "macro_f1", "fpr"]].round(4).to_string(index=False), flush=True)
    res = pd.DataFrame(results)
    res.to_csv(out_dir / f"validation_{args.tag}.csv", index=False)

    # winner (D10): traffic-only, FPR < 1% gate, best macro-F1, within 0.01 -> shorter window.
    # Rule 6: no model passes the gate -> rules only. Rule 7: winner does not beat the rules -> rules only.
    traffic = res[res["features"] == "traffic"]
    cand = traffic[traffic["model"].isin(["rf", "lgbm"]) & (traffic["fpr"] < BUDGET)]
    rules_rows = traffic[traffic["model"] == "rules"].sort_values(["macro_f1", "w"], ascending=[False, True])
    rules_best = float(rules_rows["macro_f1"].iloc[0])
    win, rules_only = None, False
    if cand.empty:
        print("\nno model passes the 1% gate on validation: the live detector runs rules only (D10 rule 6)")
        rules_only = True
    else:
        top = cand["macro_f1"].max()
        near = cand[cand["macro_f1"] >= top - 0.01].sort_values(["w", "macro_f1"], ascending=[True, False])
        win = near.iloc[0]
        print(f"\nwinner on validation: {win['model']} w={win['w']:g} macro-F1 {win['macro_f1']:.4f} FPR {win['fpr']:.4f}"
              f" (rules baseline best {rules_best:.4f}); within 0.01 (Pi timing decides in Phase 8): "
              f"{list(zip(near['model'], near['w']))}")
        if win["macro_f1"] <= rules_best:
            print("winner does not beat the rule baseline: the live detector runs rules only (D10 rule 7)")
            rules_only = True
    w = float(rules_rows["w"].iloc[0]) if rules_only else float(win["w"])
    json.dump({"rules_only": rules_only, "winner": None if win is None else win.to_dict(), "rules_best": rules_best, "w": w},
              open(out_dir / f"winner_{args.tag}.json", "w", encoding="utf-8"), indent=2, default=str)

    df = pd.read_csv(root / "tables" / f"windows_w{w:g}_{args.tag}.csv.gz")
    df = df[df["label"].notna()].reset_index(drop=True)
    tr, va = df[df["split"] == "train"].reset_index(drop=True), df[df["split"] == "val"].reset_index(drop=True)
    has_cap = bool(df.get("has_capture", pd.Series([False])).all())
    feats = TRAFFIC_FEATURES + (CAPTURE_FEATURES if has_cap else [])

    # isolation forest: leave-one-attack-out exam on validation (plan 7.3), only when a model won
    if not rules_only:
        ifo = IForest(feats).fit(tr[tr["label"] == NORMAL], va[va["label"] == NORMAL])
        rb = RuleBaseline(feats).fit(tr)
        loao = []
        for k in sorted(set(df["label"]) - {NORMAL}):
            vk = va[va["label"] == k].reset_index(drop=True)
            if vk.empty:
                continue
            m = TreeModel(win["model"], feats, win["params"]).fit(tr[tr["label"] != k].reset_index(drop=True))
            caught = lambda p: float((p != NORMAL).mean())
            loao.append({"held_out": k, "winner_catch": caught(m.predict(vk)), "iforest_catch": caught(ifo.predict(vk)),
                         "rules_catch": caught(rb.predict(vk)), "n": len(vk)})
        loao = pd.DataFrame(loao)
        loao.to_csv(out_dir / f"loao_{args.tag}.csv", index=False)
        print("\nleave-one-attack-out (share of held-out windows flagged):\n" + loao.round(3).to_string(index=False))

    if args.final:
        te = df[df["split"] == "test"].reset_index(drop=True)
        classes = sorted(df["label"].unique())

        def final(feat_list, folder):
            folder.mkdir(parents=True, exist_ok=True)
            rules = RuleBaseline(feat_list).fit(tr)                       # live rules layer (C3, C4)
            m = None if rules_only else TreeModel(win["model"], feat_list, win["params"], seed=0).fit(tr)
            pred = rules.predict(te) if rules_only else m.predict(te)
            print(f"\nTEST (used once), {folder.name}:\n" + classification_report(te["label"], pred, labels=classes, zero_division=0))
            print("confusion (rows true, cols predicted):\n" + pd.DataFrame(
                confusion_matrix(te["label"], pred, labels=classes), index=classes, columns=classes).to_string())
            card = {"model": "rules" if rules_only else win["model"], "params": None if rules_only else win["params"],
                    "window_s": w, "features": feat_list, "tau": None if rules_only else m.tau,
                    "classes": classes, "trained": time.strftime("%Y-%m-%d %H:%M"), "python": platform.python_version(),
                    "libs": {p: version(p) for p in LIBS},
                    "val": None if rules_only else {"macro_f1": win["macro_f1"], "fpr": win["fpr"]},
                    "test": {"macro_f1": macro_f1(te["label"].to_numpy(), pred, classes), "fpr": fpr(pred, te["label"].to_numpy()),
                             "report": classification_report(te["label"], pred, labels=classes, zero_division=0, output_dict=True)}}
            if m is not None:
                joblib.dump(m, folder / "detector.joblib")
            joblib.dump(rules, folder / "rules.joblib")
            json.dump(card, open(folder / "detector_card.json", "w", encoding="utf-8"), indent=2, default=str)
            print(f"saved detector + card to {folder}")

        final(feats, out_dir / "detector")
        if has_cap:   # for hops without packet capture (Windows, plan D13)
            final(TRAFFIC_FEATURES, out_dir / "detector_nocap")

if __name__ == "__main__":
    main()
