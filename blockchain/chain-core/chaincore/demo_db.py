"""Write stand-in readings into a PostgreSQL readings table, with the SAME table and the SAME reading
shape the server stores (salt included), for when the Pi and server are not running. Values are SIMULATED
(as the truck's are today). Writes to the demo database mehfooz_demo, never the real one.

    python -m chaincore.demo_db --rows 40
"""
import argparse
import json
import math
import random
import secrets

import psycopg2

from . import config
from .records import TABLE


def make(dsn, rows=40, seed=7, t0=1_765_190_000.0):
    rnd = random.Random(seed)
    con = psycopg2.connect(dsn)
    try:
        with con, con.cursor() as cur:
            cur.execute(TABLE)
            cur.execute("SELECT count(*) FROM readings")
            existing = cur.fetchone()[0]
            if existing:
                print(f"WARNING: readings already has {existing} row(s); the demo rows are added after them")
            for seq in range(1, rows + 1):
                t = seq * 5.0
                r = {"node": "truck-01", "seq": seq, "ts": round(t0 + t, 1), "simulated": True,
                     "temp_a_c": round(5.0 + 1.2 * math.sin(t / 90) + rnd.gauss(0, 0.15), 2),
                     "temp_b_c": round(4.0 + 0.9 * math.sin(t / 70 + 1) + rnd.gauss(0, 0.15), 2),
                     "humidity_pct": round(55 + rnd.gauss(0, 1.5), 1),
                     "door_open": rnd.random() < 0.03, "lat": 33.6844, "lon": 73.0479, "pi_cpu_c": 51.2}
                if seq == 20:
                    r["temp_a_c"] = 9.1          # a deliberate excursion above 8 C, for the edit demo
                body = json.dumps(r, separators=(",", ":"))
                kid, oseq = f"{(seq - 1) // 120 + 1:02x}", (seq - 1) % 120   # new session every 120, like node.py
                cur.execute("INSERT INTO readings (rx_time, oscore_kid, oscore_seq, plain_bytes, json, salt)"
                            " VALUES (%s, %s, %s, %s, %s, %s)",
                            (t0 + t + 0.031, kid, oseq, len(body), json.dumps(r), secrets.token_hex(16)))
    finally:
        con.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", type=int, default=40)
    ap.add_argument("--dsn", help="PostgreSQL DSN (default DATABASE_URL)")
    a = ap.parse_args()
    make(config.demo_url(config.database_url(a.dsn)), a.rows)
    print(f"wrote {a.rows} simulated readings to mehfooz_demo (row 20 has the 9.1 C excursion)")


if __name__ == "__main__":
    main()
