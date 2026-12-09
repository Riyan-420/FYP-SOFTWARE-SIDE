"""Req2 live detector inside hop.py (only with --detector). Uses the same feature code as training.

Every second: features of the last W seconds -> rules (replay rule, thresholds, CUSUM, range check) and the
winner model. An alert names the class and what fired it. One alert per class per 30 s, so the dashboard
is not spammed. Loads only a model whose card lists the same library versions as this machine.
"""
import json
import time
from collections import deque
from importlib.metadata import version
from pathlib import Path

import joblib
import pandas as pd

from req2.capture import CAPTURE_FEATURES, capture_features, parse_tcpdump_line
from req2.features import REPLY, REQ, Annotator, window_features
from req2.models import NORMAL

SUPPRESS_S = 30.0


def check_versions(card):
    bad = {p: (v, version(p)) for p, v in card["libs"].items() if version(p) != v}
    if bad:
        raise SystemExit("detector refused: library versions differ from the model card "
                         + ", ".join(f"{p} card {a} here {b}" for p, (a, b) in bad.items())
                         + ". Install requirements-ml.txt.")


class LiveDetector:
    def __init__(self, model_dir, alert_log=None, capture_file=None):
        d = Path(model_dir)
        self.card = json.loads((d / "detector_card.json").read_text(encoding="utf-8"))
        check_versions(self.card)
        self.model = joblib.load(d / "detector.joblib") if (d / "detector.joblib").exists() else None   # None = rules only
        self.rules = joblib.load(d / "rules.joblib")
        self.needs_cap = any(f in CAPTURE_FEATURES for f in self.card["features"])
        if self.needs_cap and not capture_file:
            raise SystemExit("this model uses capture features: start hop.py with --capture-file (tcpdump text "
                             "output), or use the detector_nocap folder")
        self.cap_path, self.cap_pos, self.cap = (Path(capture_file) if capture_file else None), 0, deque()
        self.w = float(self.card["window_s"])
        self.ann = Annotator()
        self.req, self.rep = deque(), deque()
        self.last_alert = {}
        self.rows = deque(maxlen=600)   # recent windows, for CUSUM inside the rules
        self.alert_log = open(alert_log, "a", encoding="utf-8", buffering=1) if alert_log else None
        self.times = deque(maxlen=1000)

    def add(self, rec):
        if rec.get("dir") not in (REQ, REPLY):
            return
        a = self.ann.add(rec)
        (self.req if a["dir"] == REQ else self.rep).append(a)

    def _read_capture(self):
        if not self.cap_path or not self.cap_path.exists():
            return
        with open(self.cap_path, encoding="utf-8", errors="replace") as f:
            f.seek(self.cap_pos)
            for line in f:
                if not line.endswith("\n"):
                    break                      # half-written line: read it next time
                self.cap_pos += len(line.encode("utf-8"))
                rec = parse_tcpdump_line(line)
                if rec:
                    self.cap.append(rec)

    def tick(self, now=None):
        """Score the window ending now. Returns a list of new alerts (dicts)."""
        t0 = time.perf_counter()
        now = now or time.time()
        for q in (self.req, self.rep):
            while q and q[0]["t"] <= now - self.w:
                q.popleft()
        f = window_features(list(self.req), list(self.rep), now, self.w)
        if self.needs_cap:
            self._read_capture()
            while self.cap and self.cap[0]["t"] <= now - self.w:
                self.cap.popleft()
            f.update(capture_features([c for c in self.cap if c["t"] <= now]))
        row = pd.DataFrame([{**f, "session_id": "live"}])
        self.rows.append({**f, "session_id": "live"})
        found = []
        if self.rules is not None:
            hist = pd.DataFrame(list(self.rows)).reset_index(drop=True)
            rc = self.rules.predict(hist)[-1]
            if rc != NORMAL:
                found.append((rc, "rules"))
        mc = self.model.predict(row)[0] if self.model is not None else NORMAL
        if mc != NORMAL:
            p = self.model.proba(row)[0]
            found.append((mc, f"{self.card['model']} P(normal)={p[self.model.classes.index(NORMAL)]:.2f}"))
        self.times.append(time.perf_counter() - t0)
        alerts = []
        for cls, why in found:
            if now - self.last_alert.get(cls, 0) >= SUPPRESS_S:
                self.last_alert[cls] = now
                a = {"t": now, "kind": cls, "detail": f"{cls} detected ({why}), window {self.w:g} s"}
                alerts.append(a)
                if self.alert_log:
                    self.alert_log.write(json.dumps(a) + "\n")
        return alerts
