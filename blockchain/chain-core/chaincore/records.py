"""Turn the server's stored readings into canonical bytes and fingerprints (SHA-256).

The server (server/server.py, when DATABASE_URL is set) stores each accepted reading as one row:
    readings(id SERIAL PRIMARY KEY, rx_time FLOAT8, oscore_kid TEXT, oscore_seq BIGINT,
             plain_bytes INTEGER, json TEXT, salt TEXT)
chain-core only READS this table.

Record body (what is fingerprinted), written in RFC 8785 canonical JSON (sorted keys, fixed number format)
so an honest row always gives the same bytes:
    {"type": "READING", "id": <server row id>, "rx_time": <server receive time>,
     "oscore": {"kid": <OSCORE key id of the session>, "seq": <OSCORE sequence number>},
     "plain_bytes": <size>, "reading": <JSON the truck sent>, "salt": <16 random bytes, hex>}

- The row id is inside: a record cannot move to another position without its fingerprint changing.
- The OSCORE seq restarts at every new EDHOC session, so it is kept with that session's key id.
- The salt (made by the server, stored with the row) stops anyone guessing a reading and matching it
  against the public chain. Every record is salted (readings and hand-overs).

Readings are sealed in batches: each reading is one leaf of an RFC 6962 Merkle tree (merkle.leaf_hash) and
only the batch root goes on chain. Hand-overs are sealed one by one with their plain SHA-256 (Record.hash).
"""
import hashlib
import json
from dataclasses import dataclass

import psycopg2
import rfc8785

from . import merkle

EVENT_TYPES = {"READING": 1, "GATE_IN": 2, "GATE_OUT": 3, "TRIP_END": 4}
# On chain, type 1 = a batch root of readings, 2/3 = one hand-over, 4 = the final batch root at trip end.

COLUMNS = "id, rx_time, oscore_kid, oscore_seq, plain_bytes, json, salt"
TABLE = """CREATE TABLE IF NOT EXISTS readings (
    id SERIAL PRIMARY KEY, rx_time FLOAT8, oscore_kid TEXT, oscore_seq BIGINT,
    plain_bytes INTEGER, json TEXT, salt TEXT NOT NULL)"""          # same as PG_TABLE in server/server.py


@dataclass(frozen=True)
class Record:
    rowid: int              # row id (also inside the fingerprint)
    body: dict              # what gets fingerprinted
    event_type: int         # 1..4, as stored on chain
    kind: str = "reading"   # "reading" or "handover" (which table the row is in)

    @property
    def canonical(self) -> bytes:
        return rfc8785.dumps(self.body)

    @property
    def hash(self) -> bytes:
        """Plain SHA-256 of the record (what a hand-over puts on chain)."""
        return hashlib.sha256(self.canonical).digest()

    @property
    def hash_hex(self) -> str:
        return "0x" + self.hash.hex()

    @property
    def leaf(self) -> bytes:
        """RFC 6962 leaf hash, SHA-256(0x00 || record) (what a reading contributes to its batch root)."""
        return merkle.leaf_hash(self.canonical)


def open_readonly(dsn: str) -> psycopg2.extensions.connection:
    conn = psycopg2.connect(dsn)
    conn.set_session(readonly=True, autocommit=True)
    return conn


def row_to_record(rowid, rx_time, oscore_kid, oscore_seq, plain_bytes, json_text, salt) -> Record:
    body = {"type": "READING", "id": rowid, "rx_time": rx_time,
            "oscore": {"kid": oscore_kid, "seq": oscore_seq},
            "plain_bytes": plain_bytes, "reading": json.loads(json_text), "salt": salt}
    return Record(rowid=rowid, body=body, event_type=EVENT_TYPES["READING"])


def load_records(dsn: str, after_rowid: int = 0, upto_rowid: int | None = None) -> list[Record]:
    conn = open_readonly(dsn)
    try:
        sql = f"SELECT {COLUMNS} FROM readings WHERE id > %s"
        args = [after_rowid]
        if upto_rowid is not None:
            sql += " AND id <= %s"
            args.append(upto_rowid)
        with conn.cursor() as cur:
            cur.execute(sql + " ORDER BY id", args)
            return [row_to_record(*r) for r in cur.fetchall()]
    finally:
        conn.close()
