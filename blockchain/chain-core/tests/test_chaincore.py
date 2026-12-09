import hashlib
import json

import psycopg2
import pytest
import rfc8785

from chaincore import demo_db, handovers, merkle, tamper, verify
from chaincore.batches import Manifest
from chaincore.records import load_records, row_to_record
from chaincore.seal import seal_batch, seal_once
from fake_chain import FakeChain


def execute(dsn, sql_text, params=()):
    con = psycopg2.connect(dsn)
    with con, con.cursor() as cur:
        cur.execute(sql_text, params)
    con.close()


@pytest.fixture
def sealed(schema_dsn):
    """30 demo readings sealed as one batch on an in-memory chain."""
    db = schema_dsn()
    demo_db.make(db, rows=30)
    chain = FakeChain()
    m = Manifest(db, chain.chain_id, "0xfake")
    assert seal_once(chain, m, db, 600, flush=True, quiet=True) == 1
    return db, chain, m, schema_dsn


def bad(dsn, chain, m_src):
    """Non-OK statuses of a (tampered) copy, checked with the copy's own manifest tables."""
    m = Manifest(dsn, chain.chain_id, "0xfake")
    results, problems, _ = verify.check(load_records(dsn), handovers.load_handovers(dsn), chain, m)
    return {(k, rid): s for k, rid, s, _ in results if s != verify.OK}, problems


def rec(rowid=1, json_text="{}", kid="01", seq=0, salt="00" * 16, rx=1.5, pb=10):
    return row_to_record(rowid, rx, kid, seq, pb, json_text, salt)


# --- fingerprints: SHA-256 over canonical JSON, salt and id inside ---

def test_sha256_known_vector():
    assert hashlib.sha256(b"").hexdigest() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_key_order_and_spacing_do_not_change_hash():
    assert rec(json_text=json.dumps({"b": 1, "a": 2.50})).hash == rec(json_text='{ "a":2.5,"b":1 }').hash


def test_one_digit_changes_hash():
    assert rec(json_text='{"temp_a_c": 9.1}').hash != rec(json_text='{"temp_a_c": 6.1}').hash


def test_id_oscore_and_salt_are_in_hash():
    assert rec(rowid=1).hash != rec(rowid=2).hash
    assert rec(seq=5).hash != rec(seq=6).hash and rec(kid="01").hash != rec(kid="02").hash
    assert rec(salt="00" * 16).hash != rec(salt="11" * 16).hash      # a guess without the salt never matches


def test_canonical_is_rfc8785():
    r = row_to_record(1, 1765190005.031, "01", 0, 120, '{"seq":1,"temp_a_c":5.0}', "ab" * 16)
    assert r.canonical == rfc8785.dumps(r.body)
    assert r.canonical == (b'{"id":1,"oscore":{"kid":"01","seq":0},"plain_bytes":120,"reading":{"seq":1,"temp_a_c":5},'
                           b'"rx_time":1765190005.031,"salt":"' + b"ab" * 16 + b'","type":"READING"}')
    assert r.leaf == hashlib.sha256(b"\x00" + r.canonical).digest()   # RFC 6962 leaf prefix


# --- RFC 6962 Merkle tree: published Certificate Transparency test vectors ---

RFC6962_LEAVES = [b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43",
                  b"\x50\x51\x52\x53\x54\x55\x56\x57", bytes.fromhex("606162636465666768696a6b6c6d6e6f")]
RFC6962_ROOTS = ["6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                 "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
                 "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
                 "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
                 "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
                 "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
                 "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
                 "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"]


@pytest.mark.parametrize("n", range(1, 9))
def test_merkle_root_matches_rfc6962_vectors(n):
    leaves = [merkle.leaf_hash(d) for d in RFC6962_LEAVES[:n]]
    assert merkle.root(leaves).hex() == RFC6962_ROOTS[n - 1]
    for i in range(n):                                   # every one-record proof rebuilds the root
        assert merkle.root_from_path(leaves[i], i, n, merkle.audit_path(i, leaves)) == merkle.root(leaves)


def test_odd_leaf_is_not_duplicated():
    a, b, c = (merkle.leaf_hash(x) for x in (b"a", b"b", b"c"))
    assert merkle.root([a, b, c]) != merkle.root([a, b, c, c])


# --- sealing ---

def test_one_batch_one_transaction(sealed):
    db, chain, m, _ = sealed
    assert chain.count == 1 and m.last_sealed_id() == 30
    (bid, kind, first, last, count, root_hex, *_), = m.sealed_batches()
    assert (first, last, count) == (1, 30, 30)
    assert root_hex == "0x" + merkle.root([r.leaf for r in load_records(db)]).hex()


def test_source_untouched(sealed):
    db, chain, m, _ = sealed
    before = [(r.rowid, r.body) for r in load_records(db)]
    seal_once(chain, m, db, 600, flush=True, quiet=True)
    assert [(r.rowid, r.body) for r in load_records(db)] == before


def test_batch_waits_for_batch_seconds(sealed):
    db, chain, m, _ = sealed
    execute(db, "INSERT INTO readings (rx_time, oscore_kid, oscore_seq, plain_bytes, json, salt)"
                " VALUES (1000.0, '02', 0, 5, '{\"seq\": 31}', 'aa')")
    assert seal_batch(chain, m, db, batch_seconds=600, now=1100.0, quiet=True) is None   # 100 s old: wait
    assert seal_batch(chain, m, db, batch_seconds=600, now=1700.0, quiet=True) == 2      # 700 s old: seal
    assert chain.count == 2


def test_crash_before_sending_reseals_the_same_batch(sealed):
    db, chain, m, _ = sealed
    execute(db, "INSERT INTO readings (rx_time, oscore_kid, oscore_seq, plain_bytes, json, salt)"
                " VALUES (1.0, '02', 0, 5, '{\"seq\": 31}', 'aa')")
    recs = load_records(db, after_rowid=30)
    root = merkle.root([r.leaf for r in recs])
    m.add_pending("readings", recs, "0x" + root.hex(), 600, 1.0)          # written down, then "crash"
    execute(db, "INSERT INTO readings (rx_time, oscore_kid, oscore_seq, plain_bytes, json, salt)"
                " VALUES (2.0, '02', 1, 5, '{\"seq\": 32}', 'bb')")        # a new reading arrives meanwhile
    seal_once(chain, m, db, 600, flush=True, quiet=True)
    batches = m.sealed_batches()
    assert [(b[2], b[3]) for b in batches] == [(1, 30), (31, 31), (32, 32)]   # same batch resealed, new one after
    assert chain.lookup(root)[2] != 0


def test_crash_after_sending_is_recovered_not_resent(sealed):
    db, chain, m, _ = sealed
    execute(db, "INSERT INTO readings (rx_time, oscore_kid, oscore_seq, plain_bytes, json, salt)"
                " VALUES (1.0, '02', 0, 5, '{\"seq\": 31}', 'aa')")
    recs = load_records(db, after_rowid=30)
    root = merkle.root([r.leaf for r in recs])
    m.add_pending("readings", recs, "0x" + root.hex(), 600, 1.0)
    chain.anchor(root, 1)                                                 # sent, then "crash" before recording
    seal_once(chain, m, db, 600, flush=True, quiet=True)                  # must not raise AlreadyAnchored
    assert m.pending() == [] and chain.count == 2


def test_redeploy_forgets_old_rows(sealed):
    db, chain, m, _ = sealed
    m.forget()
    assert m.sealed_batches() == [] and m.last_sealed_id() == 0


# --- the checker ---

def test_clean_is_all_ok(sealed):
    db, chain, m, _ = sealed
    assert bad(db, chain, m) == ({}, [])


@pytest.mark.parametrize("actions, expect", [
    (["edit:20"], {("reading", 20): verify.CHANGED}),
    (["delete:7"], {("reading", 7): verify.MISSING}),
    (["insert"], {("reading", 31): verify.NOT_ANCHORED}),
    (["reorder:12,13"], {("reading", 12): verify.CHANGED, ("reading", 13): verify.CHANGED}),
    (["edit:20", "delete:9", "insert", "reorder:12,13"],
     {("reading", 9): verify.MISSING, ("reading", 12): verify.CHANGED, ("reading", 13): verify.CHANGED,
      ("reading", 20): verify.CHANGED, ("reading", 31): verify.NOT_ANCHORED}),
])
def test_tamper_is_caught(sealed, actions, expect):
    db, chain, m, new_db = sealed
    out = new_db()
    tamper.tamper(db, out, actions)
    assert bad(out, chain, m) == (expect, [])


def test_row_inserted_into_a_gap_is_added(schema_dsn):
    db = schema_dsn()
    demo_db.make(db, rows=10)
    execute(db, "DELETE FROM readings WHERE id=5")                       # a gap before sealing
    chain = FakeChain()
    m = Manifest(db, 0, "0xfake")
    seal_once(chain, m, db, 600, flush=True, quiet=True)
    execute(db, "INSERT INTO readings (id, rx_time, oscore_kid, oscore_seq, plain_bytes, json, salt)"
                " VALUES (5, 1.0, '01', 4, 5, '{\"seq\": 5}', 'cc')")       # slipped into the sealed range
    assert bad(db, chain, m) == ({("reading", 5): verify.ADDED}, [])


def test_edited_manifest_is_reported(sealed):
    db, chain, m, new_db = sealed
    out = new_db()
    tamper.tamper(db, out, [])
    execute(out, "UPDATE batch_leaves SET leaf_hash='0x' || repeat('00', 32) WHERE position=3")
    statuses, problems = bad(out, chain, m)
    assert statuses == {("reading", 4): verify.CHANGED} and len(problems) == 1


def test_prove_one_reading(sealed, capsys):
    db, chain, m, new_db = sealed
    assert verify.prove(17, load_records(db), chain, m) is True
    out = new_db()
    tamper.tamper(db, out, ["edit:17"])
    assert verify.prove(17, load_records(out), chain, Manifest(out, 0, "0xfake")) is False
    assert "5 sibling hashes" in capsys.readouterr().out                  # 30 leaves -> 5 hashes


# --- hand-overs (GATE_IN / GATE_OUT): salted, sealed one by one ---

GS1 = "https://id.gs1.org/01/09506000134352/21/SN0001"


def test_handover_salt_and_types():
    a = handovers.row_to_record(1, "GATE_IN", GS1, "Gate 1", "op-07", 1796755800.0, "00" * 16)
    b = handovers.row_to_record(1, "GATE_IN", GS1, "Gate 1", "op-07", 1796755800.0, "11" * 16)
    assert a.hash != b.hash and a.event_type == 2
    assert handovers.row_to_record(2, "GATE_OUT", GS1, "g", "o", 1.0, "00").event_type == 3


def test_handovers_sealed_alone_and_edit_is_changed(sealed):
    db, chain, m, new_db = sealed
    handovers.add(db, "GATE_OUT", GS1, "Warehouse A, Gate 1", "op-07")
    handovers.add(db, "GATE_IN", GS1, "Warehouse B, Gate 2", "op-11")
    seal_once(chain, m, db, 600, quiet=True)
    assert chain.count == 3                                               # 1 batch + 2 hand-overs
    assert bad(db, chain, m) == ({}, [])
    out = new_db()
    tamper.tamper(db, out, ["handover:2"])
    assert bad(out, chain, m) == ({("handover", 2): verify.CHANGED}, [])
