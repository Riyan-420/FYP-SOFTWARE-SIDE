"""Req2 detectors with one interface: fit(train_df) then predict(df) -> class names ("normal" or an attack).

RuleBaseline  tuned thresholds + CUSUM + replay rule + range check (no ML)
TreeModel     random forest or LightGBM, with an alarm line on P(normal) for the 1% false-alarm budget
IForest       isolation forest on normal windows only (offline exam)
"""
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import GroupKFold

NORMAL = "normal"
BUDGET = 0.01


def fpr(pred, y):
    n = (y == NORMAL)
    return float((pred[n] != NORMAL).mean()) if n.any() else 0.0


class RuleBaseline:
    """One threshold per key feature, each tuned on training normal windows so that, together, they use the
    1% budget. Which rule fires gives the class. Plus CUSUM on the packet rate and error-reply rate, the replay
    rule (same OSCORE key ID and sequence number, new message ID) and the range check."""
    RULES = [  # feature, class it points to
        ("n_replay", "replay"), ("pkt_rate", "flooding"), ("max_pkts_1s", "flooding"), ("n_new_ip", "spoofing"),
        ("share_plain_req", "spoofing"), ("n_err4", "tampering"), ("seq_gap_sum", "drop_delay"),
        ("rtt_max", "drop_delay"), ("n_retx", "drop_delay"), ("share_not_coap", "flooding"),
    ]

    def __init__(self, features, range_margin=0.5, budget=BUDGET):
        self.features, self.range_margin, self.budget = features, range_margin, budget

    def fit(self, df):
        norm = df[df["label"] == NORMAL]
        rules = [(f, c) for f, c in self.RULES if f in self.features]
        q = 1 - self.budget / (len(rules) + 3)
        self.thr = {f: float(np.quantile(norm[f], q)) for f, _ in rules}
        self.rules = rules
        self.lo = norm[self.features].min()
        self.hi = norm[self.features].max()
        # CUSUM on per-window rates (windows slide by 1 s, so this is a per-second series per session)
        self.cus = {}
        for f in ("pkt_rate", "n_err4"):
            if f in self.features:
                mu, sd = float(norm[f].mean()), float(norm[f].std() or 1e-6)
                k = 0.5 * sd
                s_norm = np.concatenate([self._cusum(g[f].to_numpy(), mu, k) for _, g in norm.groupby("session_id")])
                self.cus[f] = (mu, k, float(np.quantile(s_norm, q)) + 1e-9)
        return self

    @staticmethod
    def _cusum(x, mu, k):
        s, out = 0.0, np.empty(len(x))
        for i, v in enumerate(x):
            s = max(0.0, s + v - mu - k)
            out[i] = s
        return out

    def predict(self, df):
        """Vectorised. Priority: replay rule, then thresholds (in RULES order), then CUSUM, then range check."""
        n = len(df)
        out = np.array([NORMAL] * n, dtype=object)
        free = np.ones(n, bool)

        def put(mask, cls):
            m = mask & free
            out[m] = cls
            free[m] = False

        if "n_replay" in df:
            put(df["n_replay"].to_numpy() > 0, "replay")
        for f, cls in self.rules:
            put(df[f].to_numpy() > self.thr[f], cls)
        for f, (mu, k, h) in self.cus.items():
            s = np.zeros(n)
            for _, g in df.groupby("session_id", sort=False):
                s[np.flatnonzero(df.index.isin(g.index))] = self._cusum(g[f].to_numpy(), mu, k)
            put(s > h, "flooding" if f == "pkt_rate" else "tampering")
        x = df[self.features]
        width = self.hi - self.lo
        out_rng = ((x < self.lo - self.range_margin * width) | (x > self.hi + self.range_margin * width)).any(axis=1)
        put(out_rng.to_numpy(), "anomaly")
        return out


class TreeModel:
    def __init__(self, kind, features, params, seed=0, budget=BUDGET, alarm_line=True):
        self.kind, self.features, self.params, self.seed, self.budget = kind, features, params, seed, budget
        self.alarm_line = alarm_line   # False while tuning hyperparameters: plain argmax, much faster

    def _new(self):
        if self.kind == "rf":
            return RandomForestClassifier(class_weight="balanced", random_state=self.seed, n_jobs=-1, **self.params)
        import lightgbm as lgb
        return lgb.LGBMClassifier(class_weight="balanced", random_state=self.seed, verbose=-1, n_jobs=4, **self.params)

    def fit(self, df):
        X, y = df[self.features].to_numpy(dtype=float), df["label"].to_numpy()
        self.m = self._new().fit(X, y)
        self.classes = list(self.m.classes_)
        # alarm line on P(normal), set from out-of-fold training predictions (session-grouped)
        groups = df["session_id"].to_numpy()
        n_split = min(3, len(set(groups))) if self.alarm_line else 0
        p_norm = np.full(len(df), np.nan)
        if n_split >= 2 and NORMAL in self.classes:
            for tr, te in GroupKFold(n_splits=n_split).split(X, y, groups):
                m = self._new().fit(X[tr], y[tr])
                if NORMAL in m.classes_:
                    p_norm[te] = m.predict_proba(X[te])[:, list(m.classes_).index(NORMAL)]
        pn = p_norm[(y == NORMAL) & ~np.isnan(p_norm)]
        self.tau = float(np.quantile(pn, self.budget * 0.8)) if len(pn) else None   # a little inside the budget
        return self

    def proba(self, df):
        return self.m.predict_proba(df[self.features].to_numpy(dtype=float))

    def predict(self, df):
        p = self.proba(df)
        if NORMAL not in self.classes or self.tau is None:
            return np.array(self.classes, dtype=object)[p.argmax(1)]
        ni = self.classes.index(NORMAL)
        att = p.copy()
        att[:, ni] = -1
        out = np.array(self.classes, dtype=object)[att.argmax(1)]
        out[p[:, ni] >= self.tau] = NORMAL
        return out


class IForest:
    def __init__(self, features, seed=0, budget=BUDGET):
        self.features, self.seed, self.budget = features, seed, budget

    def fit(self, df_normal, df_val_normal):
        self.m = IsolationForest(n_estimators=200, random_state=self.seed, n_jobs=-1).fit(df_normal[self.features].to_numpy(dtype=float))
        s = self.m.score_samples(df_val_normal[self.features].to_numpy(dtype=float))
        self.line = float(np.quantile(s, self.budget))    # 1% of normal validation windows fall below
        return self

    def predict(self, df):
        s = self.m.score_samples(df[self.features].to_numpy(dtype=float))
        return np.where(s < self.line, "anomaly", NORMAL).astype(object)
