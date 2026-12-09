"""The seal manifest: which records went into which on-chain fingerprint. Stored in PostgreSQL next to the data.

The chain stores only 32-byte fingerprints. To check them later you need to know which readings formed each
batch root, in which order. These tables are that receipt (an outsider needs them too, so they can be published):

    batches(chain_id, contract, batch_id, kind, first_id, last_id, leaf_count, root, status,
            batch_seconds, anchor_index, tx, block, gas, created, submit, confirm)
    batch_leaves(chain_id, contract, batch_id, position, record_id, leaf_hash)
    handover_seals(chain_id, contract, record_id, hash, anchor_index, tx, block, gas, submit, confirm)

Crash safety: a batch is written here as 'pending' BEFORE its transaction is sent. After a crash the same batch
(same readings, same root) is resealed, never a new mix that would not match a root already on chain.
Rows are keyed by (chain_id, contract): deploy() clears the rows of a contract address it reuses
(Anvil always deploys the first contract at the same address).
"""
import psycopg2

TABLES = [
    """CREATE TABLE IF NOT EXISTS batches (
        chain_id BIGINT, contract TEXT, batch_id INTEGER, kind TEXT, first_id INTEGER, last_id INTEGER,
        leaf_count INTEGER, root TEXT, status TEXT, batch_seconds FLOAT8, anchor_index INTEGER, tx TEXT,
        block BIGINT, gas BIGINT, created FLOAT8, submit FLOAT8, confirm FLOAT8,
        PRIMARY KEY (chain_id, contract, batch_id))""",
    """CREATE TABLE IF NOT EXISTS batch_leaves (
        chain_id BIGINT, contract TEXT, batch_id INTEGER, position INTEGER, record_id INTEGER, leaf_hash TEXT,
        PRIMARY KEY (chain_id, contract, batch_id, position))""",
    """CREATE TABLE IF NOT EXISTS handover_seals (
        chain_id BIGINT, contract TEXT, record_id INTEGER, hash TEXT, anchor_index INTEGER, tx TEXT,
        block BIGINT, gas BIGINT, submit FLOAT8, confirm FLOAT8,
        PRIMARY KEY (chain_id, contract, record_id))""",
]
BATCH_COLS = ("batch_id, kind, first_id, last_id, leaf_count, root, status, batch_seconds, anchor_index, "
              "tx, block, gas, created, submit, confirm")


class Manifest:
    def __init__(self, dsn, chain_id, contract):
        self.key = (int(chain_id), contract.lower())
        self.con = psycopg2.connect(dsn)
        self.con.autocommit = True
        with self.con.cursor() as cur:
            for t in TABLES:
                cur.execute(t)

    def close(self):
        self.con.close()

    def _q(self, sql, args=(), fetch=None):
        with self.con.cursor() as cur:
            cur.execute(sql, args)
            if fetch == "one":
                return cur.fetchone()
            if fetch == "all":
                return cur.fetchall()

    def forget(self):
        """Drop every row of this (chain, contract): used when a contract address is reused by a new deploy."""
        for t in ("batches", "batch_leaves", "handover_seals"):
            self._q(f"DELETE FROM {t} WHERE chain_id=%s AND contract=%s", self.key)

    # --- reading batches ---
    def last_sealed_id(self) -> int:
        r = self._q("SELECT MAX(last_id) FROM batches WHERE chain_id=%s AND contract=%s", self.key, "one")
        return r[0] or 0

    def pending(self):
        return self._q(f"SELECT {BATCH_COLS} FROM batches WHERE chain_id=%s AND contract=%s AND status='pending'"
                       " ORDER BY batch_id", self.key, "all")

    def add_pending(self, kind, records, root_hex, batch_seconds, now) -> int:
        r = self._q("SELECT COALESCE(MAX(batch_id), 0) + 1 FROM batches WHERE chain_id=%s AND contract=%s",
                    self.key, "one")
        bid = r[0]
        self.con.autocommit = False
        try:
            with self.con, self.con.cursor() as cur:   # one transaction: batch row and all its leaves, or nothing
                cur.execute("INSERT INTO batches (chain_id, contract, batch_id, kind, first_id, last_id, leaf_count,"
                            " root, status, batch_seconds, created) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'pending',%s,%s)",
                            (*self.key, bid, kind, records[0].rowid, records[-1].rowid, len(records), root_hex,
                             batch_seconds, now))
                cur.executemany("INSERT INTO batch_leaves VALUES (%s,%s,%s,%s,%s,%s)",
                                [(*self.key, bid, i, r.rowid, "0x" + r.leaf.hex()) for i, r in enumerate(records)])
        finally:
            self.con.autocommit = True
        return bid

    def mark_sealed(self, bid, res):
        self._q("UPDATE batches SET status='sealed', anchor_index=%s, tx=%s, block=%s, gas=%s, submit=%s, confirm=%s"
                " WHERE chain_id=%s AND contract=%s AND batch_id=%s",
                (res["index"], res["tx"], res["block"], res["gas"], res["submit"], res["confirm"], *self.key, bid))

    def sealed_batches(self):
        return self._q(f"SELECT {BATCH_COLS} FROM batches WHERE chain_id=%s AND contract=%s AND status='sealed'"
                       " ORDER BY batch_id", self.key, "all")

    def leaves(self, bid):
        """[(position, record_id, leaf_hash_hex)] in tree order."""
        return self._q("SELECT position, record_id, leaf_hash FROM batch_leaves"
                       " WHERE chain_id=%s AND contract=%s AND batch_id=%s ORDER BY position", (*self.key, bid), "all")

    # --- hand-overs ---
    def last_handover_id(self) -> int:
        r = self._q("SELECT MAX(record_id) FROM handover_seals WHERE chain_id=%s AND contract=%s", self.key, "one")
        return r[0] or 0

    def add_handover(self, record_id, hash_hex, res):
        self._q("INSERT INTO handover_seals VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (*self.key, record_id, hash_hex, res["index"], res["tx"], res["block"], res["gas"],
                 res["submit"], res["confirm"]))

    def handover_seals(self) -> dict:
        """{record_id: hash_hex}"""
        return dict(self._q("SELECT record_id, hash FROM handover_seals WHERE chain_id=%s AND contract=%s",
                            self.key, "all"))

    def handover_stats(self):
        return self._q("SELECT gas, confirm - submit FROM handover_seals WHERE chain_id=%s AND contract=%s"
                       " AND gas IS NOT NULL", self.key, "all")
