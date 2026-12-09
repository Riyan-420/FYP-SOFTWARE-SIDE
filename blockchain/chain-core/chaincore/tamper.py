"""Make a tampered COPY of the data for the demo. The original tables are never touched.

    python -m chaincore.tamper edit:5 delete:9 insert reorder:12,13          # copy of the real data
    python -m chaincore.tamper --demo edit:20                                 # copy of the demo data
    python -m chaincore.verify --schema tampered_demo                         # then check the copy

  edit:N        reading N: lower temp A by 3.0 C (hides an excursion, e.g. 9.1 -> 6.1)
  delete:N      delete reading N
  insert        add a fake reading at the end
  reorder:A,B   swap the contents of readings A and B, keeping their ids
  handover:N    hand-over N: change who received it (operator)

The readings, hand-overs and the seal manifest are copied into schema --out-schema (default tampered_demo)
of the SAME database, so the copy can be checked against the chain that sealed the original.
"""
import argparse
import json
import secrets

import psycopg2
from psycopg2 import sql

from . import config, handovers
from .batches import TABLES as MANIFEST_TABLES
from .records import COLUMNS, TABLE, open_readonly

DATA_COLS = "rx_time, oscore_kid, oscore_seq, plain_bytes, json, salt"   # everything except id
COPIED = [("readings", TABLE), ("custody_events", handovers.TABLE)] + [
    (t.split("EXISTS ")[1].split(" ")[0], t) for t in MANIFEST_TABLES]


def tamper(src, out, actions):
    """src, out: PostgreSQL DSNs. out must point at a different schema than src."""
    if out == src:
        raise SystemExit("refusing to tamper the source tables in place")
    s = open_readonly(src)
    data = {}
    with s.cursor() as cur:
        for name, _ in COPIED:
            cur.execute("SELECT to_regclass(%s)", (name,))
            if cur.fetchone()[0] is None:
                data[name] = ([], [])
                continue
            cur.execute(f"SELECT * FROM {name}" + (" ORDER BY id" if name in ("readings", "custody_events") else ""))
            data[name] = ([c.name for c in cur.description], cur.fetchall())
    s.close()

    d = psycopg2.connect(out)
    done = []
    try:
        with d, d.cursor() as cur:
            for name, ddl in COPIED:
                cur.execute(ddl)
                cur.execute(f"DELETE FROM {name}")
                cols, rows = data[name]
                if rows:
                    cur.executemany(f"INSERT INTO {name} ({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))})",
                                    rows)
            for name in ("readings", "custody_events"):   # keep serial counters after the copied ids
                cur.execute(f"SELECT setval(pg_get_serial_sequence('{name}', 'id'), COALESCE(MAX(id), 0) + 1, false)"
                            f" FROM {name}")
            for a in actions:
                kind, _, arg = a.partition(":")
                if kind == "edit":
                    n = int(arg)
                    cur.execute("SELECT json FROM readings WHERE id=%s", (n,))
                    js = json.loads(cur.fetchone()[0])
                    old = js["temp_a_c"]
                    js["temp_a_c"] = round(old - 3.0, 2)
                    cur.execute("UPDATE readings SET json=%s WHERE id=%s", (json.dumps(js), n))
                    done.append(f"reading {n}: temp A {old} -> {js['temp_a_c']}")
                elif kind == "delete":
                    cur.execute("DELETE FROM readings WHERE id=%s", (int(arg),))
                    done.append(f"reading {arg}: deleted")
                elif kind == "insert":
                    cur.execute(f"SELECT {DATA_COLS} FROM readings ORDER BY id DESC LIMIT 1")
                    rx, kid, oseq, pb, js, _ = cur.fetchone()
                    js = json.loads(js)
                    js["seq"] += 1
                    js["ts"] = round(js["ts"] + 5, 1)
                    js["temp_a_c"] = 5.0
                    cur.execute(f"INSERT INTO readings ({DATA_COLS}) VALUES (%s, %s, %s, %s, %s, %s)",
                                (rx + 5, kid, (oseq or 0) + 1, pb, json.dumps(js), secrets.token_hex(16)))
                    done.append("fake reading added at the end")
                elif kind == "reorder":
                    x, y = (int(v) for v in arg.split(","))
                    cur.execute(f"SELECT id, {DATA_COLS} FROM readings WHERE id IN (%s, %s)", (x, y))
                    got = {r[0]: r[1:] for r in cur.fetchall()}
                    for target, source in ((x, y), (y, x)):
                        cur.execute("UPDATE readings SET rx_time=%s, oscore_kid=%s, oscore_seq=%s, plain_bytes=%s,"
                                    " json=%s, salt=%s WHERE id=%s", (*got[source], target))
                    done.append(f"readings {x} and {y}: contents swapped, ids kept")
                elif kind == "handover":
                    cur.execute("UPDATE custody_events SET operator=operator || '-forged' WHERE id=%s", (int(arg),))
                    done.append(f"hand-over {arg}: operator changed")
                else:
                    raise SystemExit(f"unknown action {a}")
    finally:
        d.close()
    return done


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("actions", nargs="+")
    ap.add_argument("--db", help="source PostgreSQL DSN (default DATABASE_URL = the real server data)")
    ap.add_argument("--demo", action="store_true", help="copy the demo database mehfooz_demo instead")
    ap.add_argument("--out-schema", default="tampered_demo", help="schema that will hold the tampered copy")
    args = ap.parse_args()
    src = config.resolve_db(args)
    base = psycopg2.connect(src)
    with base, base.cursor() as cur:
        cur.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(args.out_schema)))
    base.close()
    for line in tamper(src, config.with_schema(src, args.out_schema), args.actions):
        print("tampered:", line)
    print(f"wrote the tampered copy to schema {args.out_schema}; check it with: "
          f"python -m chaincore.verify{' --demo' if args.demo else ''} --schema {args.out_schema}")


if __name__ == "__main__":
    main()
