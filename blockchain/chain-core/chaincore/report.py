"""RQ3 measurements from the seal manifest, per batch interval (the trade-off result).

    python -m chaincore.report                     # Anvil contract
    python -m chaincore.report --network sepolia   # Sepolia contract (report THESE numbers)

For each --batch-seconds setting used:
  gas per reading   = batch gas / readings in the batch (bigger batches = cheaper per reading)
  unprotected time  = batch confirmed - reading received (how long a reading could be changed unnoticed)
  confirm delay     = transaction sent -> confirmed
Hand-overs are sealed one by one: gas and delay per hand-over.
Anvil numbers only show the code works (instant blocks, different gas rules); report Sepolia numbers.
"""
import argparse
import statistics

import psycopg2

from . import config
from .batches import Manifest


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    config.add_net_args(ap)
    config.add_db_args(ap)
    args = ap.parse_args()
    from .chain import Web3Chain
    chain = Web3Chain.from_env(args.network, need_key=False)
    dsn = config.resolve_db(args)
    m = Manifest(dsn, chain.chain_id, chain.address)
    con = psycopg2.connect(dsn)
    with con.cursor() as cur:
        cur.execute("""SELECT b.batch_seconds, b.batch_id, b.leaf_count, b.gas, b.confirm - b.submit,
                              b.confirm - r.rx_time
                       FROM batches b JOIN batch_leaves l USING (chain_id, contract, batch_id)
                       JOIN readings r ON r.id = l.record_id
                       WHERE b.chain_id=%s AND b.contract=%s AND b.status='sealed' AND b.gas IS NOT NULL""", m.key)
        rows = cur.fetchall()
    con.close()
    print(f"contract {chain.address} (chain id {chain.chain_id})")
    if not rows:
        print("no sealed batches with measurements yet")
    by = {}
    for secs, bid, n, gas, delay, unprot in rows:
        d = by.setdefault(secs, {"batches": {}, "unprot": []})
        d["batches"][bid] = (n, gas, delay)
        d["unprot"].append(unprot)
    print(f"{'batch every':>12} {'batches':>8} {'readings':>9} {'gas/batch':>10} {'gas/reading':>12} "
          f"{'confirm s (med)':>16} {'unprotected s (med / p95 / max)':>32}")
    for secs in sorted(by):
        b = by[secs]["batches"].values()
        u = by[secs]["unprot"]
        n_read = sum(n for n, _, _ in b)
        gas_b = statistics.median(g for _, g, _ in b)
        gas_r = sum(g for _, g, _ in b) / n_read
        conf = statistics.median(dl for _, _, dl in b)
        print(f"{secs:>11g}s {len(b):>8} {n_read:>9} {gas_b:>10.0f} {gas_r:>12.0f} {conf:>16.2f} "
              f"{statistics.median(u):>12.1f} / {pct(u, 95):>6.1f} / {max(u):>6.1f}")
    hs = m.handover_stats()
    if hs:
        print(f"hand-overs: {len(hs)} sealed one by one, gas median {statistics.median(g for g, _ in hs):.0f}, "
              f"confirm median {statistics.median(d for _, d in hs):.2f} s")


if __name__ == "__main__":
    main()
