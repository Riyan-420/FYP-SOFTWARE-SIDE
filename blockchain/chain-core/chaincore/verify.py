"""Check the stored readings and hand-overs against the chain.

    python -m chaincore.verify                          # check the real server data (Anvil)
    python -m chaincore.verify --network sepolia        # ... against the Sepolia contract
    python -m chaincore.verify --schema tampered_demo   # check a tampered copy (made by chaincore.tamper)
    python -m chaincore.verify --prove 42               # check ONE reading with its Merkle proof
    python -m chaincore.verify --all                    # also print every OK record

Readings are checked batch by batch: the batch root must be on chain, and each reading's leaf must still
match the leaf recorded when the batch was sealed (the manifest, batches.py). Each record gets one status:
  OK            unchanged since it was sealed
  CHANGED       its content differs from what was sealed (edited, or swapped with another row)
  MISSING       it was sealed but the row is gone (deleted)
  ADDED         a row inside a sealed batch's id range that was not in the batch (inserted later)
  NOT ANCHORED  newer than the last sealed batch (waiting for the next one), or a hand-over never sealed
A batch whose root is not on chain, or whose manifest no longer rebuilds that root, is reported too.
Checking needs no wallet key: anyone with the data, the manifest and the chain can do it.
"""
import argparse
import time

from . import config, merkle
from .batches import Manifest
from .handovers import load_handovers
from .records import load_records

OK, CHANGED, MISSING, ADDED, NOT_ANCHORED = "OK", "CHANGED", "MISSING", "ADDED", "NOT ANCHORED"
COLOUR = {OK: "\033[32m", CHANGED: "\033[31m", MISSING: "\033[31m", ADDED: "\033[33m", NOT_ANCHORED: "\033[33m"}


def _b(h: str) -> bytes:
    return bytes.fromhex(h[2:] if h.startswith("0x") else h)


def check(readings, handovers, chain, m):
    """Returns (results, batch_problems, unknown_on_chain).
    results: [(kind, record_id, status, batch_id_or_None)]; batch_problems: [(batch_id, text)]."""
    on_chain = {h: i for h, i in chain.all_anchors()}
    current = {r.rowid: r for r in readings}
    results, problems, covered, known = [], [], set(), set()
    last_sealed = 0
    for bid, kind, first, last, count, root_hex, *_ in m.sealed_batches():
        root = _b(root_hex)
        known.add(root)
        last_sealed = max(last_sealed, last)
        leaves = m.leaves(bid)
        if root not in on_chain:
            problems.append((bid, "batch root is NOT on chain"))
        if merkle.root([_b(lh) for _, _, lh in leaves]) != root or len(leaves) != count:
            problems.append((bid, "manifest does not rebuild the root on chain (manifest edited)"))
        in_batch = set()
        for _, rid, lh in leaves:
            in_batch.add(rid)
            covered.add(rid)
            r = current.get(rid)
            status = MISSING if r is None else OK if "0x" + r.leaf.hex() == lh else CHANGED
            results.append(("reading", rid, status, bid))
        for rid in sorted(current):
            if first <= rid <= last and rid not in in_batch:
                covered.add(rid)
                results.append(("reading", rid, ADDED, bid))
    for rid in sorted(current):
        if rid not in covered:
            results.append(("reading", rid, ADDED if rid <= last_sealed else NOT_ANCHORED, None))

    seals = m.handover_seals()
    known |= {_b(h) for h in seals.values()}
    hcur = {h.rowid: h for h in handovers}
    for rid, h in sorted(hcur.items()):
        status = OK if h.hash in on_chain else CHANGED if rid in seals else NOT_ANCHORED
        results.append(("handover", rid, status, None))
    for rid in sorted(set(seals) - set(hcur)):
        results.append(("handover", rid, MISSING, None))
    unknown = sorted(i for h, i in on_chain.items() if h not in known)
    return results, problems, unknown


def prove(record_id, readings, chain, m):
    """Check one reading alone: its leaf + audit path -> root, and that root on chain."""
    r = {x.rowid: x for x in readings}.get(record_id)
    for bid, kind, first, last, count, root_hex, *_ in m.sealed_batches():
        leaves = m.leaves(bid)
        pos = next((p for p, rid, _ in leaves if rid == record_id), None)
        if pos is None:
            continue
        path = merkle.audit_path(pos, [_b(lh) for _, _, lh in leaves])
        print(f"reading {record_id} is leaf {pos} of {count} in batch {bid}; proof = {len(path)} sibling hashes")
        if r is None:
            print("  the row is gone from the database: MISSING")
            return False
        rebuilt = merkle.root_from_path(r.leaf, pos, count, path)
        t, _, idx = chain.lookup(rebuilt)
        ok = rebuilt == _b(root_hex) and idx != 0
        print(f"  root rebuilt from the current row: {rebuilt.hex()[:32]}..")
        on = f"yes, anchor #{idx} at {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t))}" if idx else "NO"
        print(f"  on chain: {on}")
        print(f"  result: {'OK, unchanged since sealing' if ok else 'CHANGED: this reading is not what was sealed'}")
        return ok
    print(f"reading {record_id} is not in any sealed batch yet (NOT ANCHORED)")
    return False


def show(results, problems, unknown, all_rows=False):
    counts = {}
    for kind, rid, status, bid in results:
        counts[status] = counts.get(status, 0) + 1
        if all_rows or status != OK:
            where = f"batch {bid}" if bid else ""
            print(f"{COLOUR[status]}{status:<13}\033[0m {kind:<8} {rid:>6}  {where}")
    for bid, text in problems:
        print(f"\033[31mBATCH PROBLEM\033[0m batch {bid}: {text}")
    if unknown:
        print(f"note: {len(unknown)} hash(es) on chain that the manifest does not know (chain index {unknown[:5]}..)")
    extra = f", batch problems {len(problems)}" if problems else ""
    print("summary: " + ", ".join(f"{k} {v}" for k, v in counts.items()) + extra)
    return counts


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    config.add_net_args(ap)
    config.add_db_args(ap)
    ap.add_argument("--all", action="store_true", help="print OK records too")
    ap.add_argument("--prove", type=int, metavar="ID", help="check one reading with its Merkle proof")
    args = ap.parse_args()
    from .chain import Web3Chain
    chain = Web3Chain.from_env(args.network, need_key=False)   # checking needs no key: anyone can do it
    db = config.resolve_db(args)
    m = Manifest(db, chain.chain_id, chain.address)
    readings = load_records(db)
    if args.prove is not None:
        raise SystemExit(0 if prove(args.prove, readings, chain, m) else 1)
    t0 = time.perf_counter()
    handovers = load_handovers(db)
    results, problems, unknown = check(readings, handovers, chain, m)
    dt = time.perf_counter() - t0
    print(f"checked {len(readings)} readings + {len(handovers)} hand-overs\n"
          f"  against contract {chain.address} (chain id {chain.chain_id})")
    counts = show(results, problems, unknown, args.all)
    n = max(len(readings) + len(handovers), 1)
    print(f"check time {dt * 1000:.0f} ms total, {dt * 1e6 / n:.0f} us per record")
    raise SystemExit(0 if set(counts) <= {OK, NOT_ANCHORED} and not problems else 1)


if __name__ == "__main__":
    main()
