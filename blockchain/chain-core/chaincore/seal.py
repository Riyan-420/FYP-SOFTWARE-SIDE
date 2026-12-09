"""Seal the server's data on chain: readings in Merkle batches (one root per batch), hand-overs one by one.

    python -m chaincore.seal                              # seal everything not sealed yet as one batch, then stop
    python -m chaincore.seal --watch                      # keep going: a batch every --batch-seconds (default 600)
    python -m chaincore.seal --watch --batch-seconds 30   # live demo: a batch every 30 s
    python -m chaincore.seal --now                        # tell the running --watch to close its batch right now
    python -m chaincore.seal --now --trip-end             # ... as the trip's final batch (type 4 on chain)
    python -m chaincore.seal --watch --batches 10         # experiment: stop after 10 batches
    add --network sepolia for the public test network, --demo for the demo database

A batch closes when its oldest reading has waited --batch-seconds: that is the longest a reading stays
unprotected (plus the time the chain takes to confirm). Hand-overs never wait: each is sealed at once.
Only one seal process can run per database and network (a PostgreSQL lock); a second one stops with a message.
It only READS the readings and custody_events tables. It writes the seal manifest (batches.py).
"""
import argparse
import time
import traceback

import psycopg2

from . import config, merkle
from .batches import Manifest
from .handovers import load_handovers
from .records import EVENT_TYPES, load_records

NOW_FLAG = config.HERE / "data" / "seal_now.flag"
LOCK_ID = 727120        # arbitrary number: PostgreSQL advisory lock "a sealer is running"


def _show(label, n, h_hex, res, quiet):
    if quiet:
        return
    gas = "recovered" if res.get("gas") is None else f"gas {res['gas']:>7}"
    ms = "" if res.get("submit") is None else f"{1000 * (res['confirm'] - res['submit']):7.0f} ms"
    print(f"{label:<10} {n:>5}  {h_hex[:18]}..  index {res['index']:>5}  {gas}  {ms}")


def _anchor_or_recover(chain, h: bytes, event_type: int) -> dict:
    """Crash safety: if this exact hash is already on chain (sent before a crash), record it instead of
    sending it again (the contract would refuse the duplicate and sealing would stop forever)."""
    t, _, idx = chain.lookup(h)
    if idx:
        return {"index": idx, "tx": None, "block": None, "gas": None, "submit": None, "confirm": float(t)}
    return chain.anchor(h, event_type)


def seal_handovers(chain, m, dsn, quiet=False) -> int:
    recs = load_handovers(dsn, after_rowid=m.last_handover_id())
    for r in recs:
        res = _anchor_or_recover(chain, r.hash, r.event_type)
        m.add_handover(r.rowid, r.hash_hex, res)
        _show(r.body["type"].lower().replace("_", "-"), r.rowid, r.hash_hex, res, quiet)
    return len(recs)


def resume_pending(chain, m, quiet=False) -> int:
    """Batches written down but not confirmed (crash between writing and sealing): seal exactly those."""
    rows = m.pending()
    for bid, kind, first, last, count, root_hex, *_ in rows:
        etype = EVENT_TYPES["TRIP_END" if kind == "trip_end" else "READING"]
        res = _anchor_or_recover(chain, bytes.fromhex(root_hex[2:]), etype)
        m.mark_sealed(bid, res)
        _show("batch", bid, root_hex, res, quiet)
    return len(rows)


def seal_batch(chain, m, dsn, batch_seconds, flush=False, trip_end=False, now=None, quiet=False):
    """Close one batch of all unsealed readings if the oldest has waited batch_seconds (or flush). -> batch id."""
    now = time.time() if now is None else now
    recs = load_records(dsn, after_rowid=m.last_sealed_id())
    if not recs or (not flush and now - recs[0].body["rx_time"] < batch_seconds):
        return None
    root = merkle.root([r.leaf for r in recs])
    kind = "trip_end" if trip_end else "readings"
    bid = m.add_pending(kind, recs, "0x" + root.hex(), batch_seconds, now)     # written down BEFORE sending
    res = _anchor_or_recover(chain, root, EVENT_TYPES["TRIP_END" if trip_end else "READING"])
    m.mark_sealed(bid, res)
    if not quiet:
        ms = "" if res["submit"] is None else f"{1000 * (res['confirm'] - res['submit']):.0f} ms"
        print(f"batch {bid}: readings {recs[0].rowid}-{recs[-1].rowid} ({len(recs)} leaves) root {root.hex()[:16]}.."
              f"  index {res['index']}  gas {res['gas']}  {ms}{'  (trip end)' if trip_end else ''}")
    return bid


def seal_once(chain, m, dsn, batch_seconds, flush=False, trip_end=False, quiet=False):
    resume_pending(chain, m, quiet)
    seal_handovers(chain, m, dsn, quiet)
    return seal_batch(chain, m, dsn, batch_seconds, flush, trip_end, quiet=quiet)


def _take_now_flag():
    if NOW_FLAG.exists():
        trip_end = NOW_FLAG.read_text(encoding="utf-8").strip() == "trip_end"
        NOW_FLAG.unlink()
        return True, trip_end
    return False, False


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    config.add_net_args(ap)
    config.add_db_args(ap)
    ap.add_argument("--watch", action="store_true", help="keep sealing as new data arrives")
    ap.add_argument("--batch-seconds", type=float, default=600, help="close a batch when its oldest reading is this old")
    ap.add_argument("--batches", type=int, help="with --watch: stop after this many batches")
    ap.add_argument("--now", action="store_true", help="tell the running --watch to close its batch now")
    ap.add_argument("--trip-end", action="store_true", help="the closed batch is the trip's final one (type 4)")
    args = ap.parse_args()

    if args.now:
        NOW_FLAG.parent.mkdir(exist_ok=True)
        NOW_FLAG.write_text("trip_end" if args.trip_end else "now", encoding="utf-8")
        print("asked the running seal --watch to close its batch now (it checks every second)")
        return

    dsn = config.resolve_db(args)
    from .chain import Web3Chain
    chain = Web3Chain.from_env(args.network)
    lock = psycopg2.connect(dsn)
    with lock.cursor() as cur:   # one sealer per (database, chain); Anvil and Sepolia may run side by side
        cur.execute("SELECT pg_try_advisory_lock(%s, %s)", (LOCK_ID, chain.chain_id % 2**31))
        if not cur.fetchone()[0]:
            raise SystemExit("another seal process is already running for this chain; use seal --now to signal it")
    m = Manifest(dsn, chain.chain_id, chain.address)
    print(f"sealing readings (batches) and hand-overs (one by one)\n  -> contract {chain.address} on chain id"
          f" {chain.chain_id}, batch every {args.batch_seconds:g} s")
    if not args.watch:
        seal_once(chain, m, dsn, args.batch_seconds, flush=True, trip_end=args.trip_end)
        return
    done, last_check = 0, 0.0
    while args.batches is None or done < args.batches:
        time.sleep(1)
        flush, trip_end = _take_now_flag()
        if not flush and time.time() - last_check < 2:
            continue
        last_check = time.time()
        try:
            if seal_once(chain, m, dsn, args.batch_seconds, flush, trip_end):
                done += 1
        except Exception:   # a network blip or a restarted chain must not end the watch
            print("seal error (will retry):", traceback.format_exc(limit=1).strip().splitlines()[-1])


if __name__ == "__main__":
    main()
