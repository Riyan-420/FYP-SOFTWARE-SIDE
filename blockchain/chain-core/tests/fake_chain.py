"""An in-memory stand-in for the CargoAnchor contract, with the same rules
(owner only is implied; no duplicate hashes; index rises from 1). Used only by the tests,
so the checker logic can be tested without a running blockchain."""
import time


class FakeChain:
    chain_id = 0

    def __init__(self):
        self.store, self.count = {}, 0

    def anchor(self, h: bytes, event_type: int):
        assert len(h) == 32
        if not 1 <= event_type <= 4:
            raise ValueError("BadEventType")
        if h in self.store:
            raise ValueError("AlreadyAnchored")
        self.count += 1
        now = time.time()
        self.store[h] = (int(now), event_type, self.count)
        return {"index": self.count, "tx": "0x" + "ab" * 32, "block": self.count,
                "gas": 0, "submit": now, "confirm": now}

    def lookup(self, h):
        return self.store.get(h, (0, 0, 0))

    def all_anchors(self):
        return [(h, v[2]) for h, v in self.store.items()]
