"""Custody hand-overs (GATE_IN / GATE_OUT): stored in PostgreSQL, one hash each on chain.

Until the QR phone app exists, a hand-over is added from the command line:

    python -m chaincore.handovers add --type GATE_OUT --consignment "https://id.gs1.org/01/09506000134352/21/SN0001" \
        --gate "Warehouse A, Gate 1" --operator "op-07"
    python -m chaincore.handovers list
    (add --demo to use the demo database)

Table (same database as the readings):
    custody_events(id SERIAL PRIMARY KEY, event_type TEXT, consignment TEXT, gate TEXT,
                   operator TEXT, event_time FLOAT8, salt TEXT)

Fingerprint: SHA-256 of the RFC 8785 canonical JSON. Each hand-over is sealed on its own (type 2 or 3), not in a batch:
    {"type": "GATE_IN"|"GATE_OUT", "id": .., "consignment": .., "gate": .., "operator": .., "time": .., "salt": ..}

Hand-overs ARE salted (16 random bytes, kept next to the event, never on chain): their fields are easy
to guess (few consignments, few gates, a known time window), so without a salt anyone could hash
guesses and match them against the public chain. Readings are salted the same way (records.py).
"""
import argparse
import secrets
import time

import psycopg2

from . import config
from .records import EVENT_TYPES, Record, open_readonly

TABLE = """CREATE TABLE IF NOT EXISTS custody_events (
    id SERIAL PRIMARY KEY, event_type TEXT NOT NULL CHECK (event_type IN ('GATE_IN', 'GATE_OUT')),
    consignment TEXT NOT NULL, gate TEXT NOT NULL, operator TEXT NOT NULL,
    event_time FLOAT8 NOT NULL, salt TEXT NOT NULL)"""
COLUMNS = "id, event_type, consignment, gate, operator, event_time, salt"
KIND = "handover"


def row_to_record(rowid, event_type, consignment, gate, operator, event_time, salt) -> Record:
    body = {"type": event_type, "id": rowid, "consignment": consignment, "gate": gate,
            "operator": operator, "time": event_time, "salt": salt}
    return Record(rowid=rowid, body=body, event_type=EVENT_TYPES[event_type], kind=KIND)


def add(dsn, event_type, consignment, gate, operator, event_time=None) -> int:
    if event_type not in ("GATE_IN", "GATE_OUT"):
        raise ValueError("event_type must be GATE_IN or GATE_OUT")
    con = psycopg2.connect(dsn)
    try:
        with con, con.cursor() as cur:
            cur.execute(TABLE)
            cur.execute("INSERT INTO custody_events (event_type, consignment, gate, operator, event_time, salt)"
                        " VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                        (event_type, consignment, gate, operator, event_time or round(time.time(), 3),
                         secrets.token_hex(16)))
            return cur.fetchone()[0]
    finally:
        con.close()


def load_handovers(dsn, after_rowid=0, limit=None) -> list[Record]:
    conn = open_readonly(dsn)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT to_regclass('custody_events')")
            if cur.fetchone()[0] is None:          # no hand-overs recorded yet
                return []
            sql = f"SELECT {COLUMNS} FROM custody_events WHERE id > %s ORDER BY id"
            args = [after_rowid]
            if limit:
                sql += " LIMIT %s"
                args.append(limit)
            cur.execute(sql, args)
            return [row_to_record(*r) for r in cur.fetchall()]
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add", help="record one hand-over")
    a.add_argument("--type", required=True, choices=["GATE_IN", "GATE_OUT"])
    a.add_argument("--consignment", required=True, help="GS1 Digital Link of the consignment (from its QR code)")
    a.add_argument("--gate", required=True)
    a.add_argument("--operator", required=True)
    config.add_db_args(a)
    ls = sub.add_parser("list", help="show recorded hand-overs")
    config.add_db_args(ls)
    args = ap.parse_args()
    dsn = config.resolve_db(args)
    if args.cmd == "add":
        n = add(dsn, args.type, args.consignment, args.gate, args.operator)
        print(f"hand-over {n} recorded ({args.type}); seal it with: python -m chaincore.seal"
              f"{' --demo' if args.demo else ''}")
    else:
        for r in load_handovers(dsn):
            b = r.body
            print(f"{r.rowid:>4}  {b['type']:<8}  {b['consignment']}  {b['gate']}  {b['operator']}  "
                  f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(b['time']))}")


if __name__ == "__main__":
    main()
