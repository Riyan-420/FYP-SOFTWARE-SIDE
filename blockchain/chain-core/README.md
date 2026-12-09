# chain-core: Merkle-batch sealing of truck readings + one-by-one sealing of hand-overs (Req3)

Updated 9 Dec 2026 to match the slides: **SHA-256**, a **random salt on every record**, and truck readings
**batched into one Merkle root** per transaction. Custody hand-overs (GATE_IN / GATE_OUT) are sealed one by one.

## How it works

1. The server (`server/server.py` in the software repo, branch `abdul/req3-postgres-readings`) stores each accepted
   Pi reading in PostgreSQL with a server `id`, its OSCORE key id + sequence number and a **random 16-byte salt**.
2. `seal` collects unsealed readings. When the oldest has waited `--batch-seconds`, it builds an **RFC 6962
   (Certificate Transparency) Merkle tree**: leaf = SHA-256(0x00 || reading), node = SHA-256(0x01 || left || right).
   Only the 32-byte **root** goes on chain (type 1), in one transaction.
3. Each hand-over is sealed at once on its own: SHA-256 of the salted event (type 2 = GATE_IN, 3 = GATE_OUT).
4. The **manifest** (PostgreSQL tables `batches`, `batch_leaves`, `handover_seals`) records which readings formed
   each root, in which order. `verify` rebuilds every root from the current data and names each changed record.
   `verify --prove ID` checks one reading with about log2(n) sibling hashes.

Records are written in RFC 8785 canonical JSON first, so an honest row always gives the same bytes.

## Files

| File | What it does |
|---|---|
| `src/CargoAnchor.sol` | The contract (unchanged): `anchor(hash, type)` owner only, no duplicates; `anchoredAt(hash)`; `Anchored` event |
| `test/CargoAnchor.t.sol` | 7 Foundry tests |
| `chaincore/records.py` | Reading row -> canonical JSON (id, OSCORE kid + seq, salt inside) -> SHA-256 / RFC 6962 leaf |
| `chaincore/merkle.py` | RFC 6962 Merkle tree: root, audit path (proof), rebuild root from a proof |
| `chaincore/batches.py` | The seal manifest in PostgreSQL; crash-safe (a batch is written down before it is sent) |
| `chaincore/handovers.py` | Custody hand-overs: table, `add` / `list` CLI, salted SHA-256 |
| `chaincore/seal.py` | `--watch` seals a batch every `--batch-seconds`; `--now` closes the batch at once; hand-overs one by one |
| `chaincore/verify.py` | OK / CHANGED / MISSING / ADDED / NOT ANCHORED per record; `--prove ID`; needs no wallet key |
| `chaincore/tamper.py` | A tampered **copy** (separate schema) for the demo: edit, delete, insert, reorder, handover |
| `chaincore/report.py` | RQ3 table per batch interval: gas per reading, confirm delay, unprotected time |
| `chaincore/deploy.py` | Deploys the contract; saves its address per chain; clears old seal records of a reused address |
| `chaincore/demo_db.py` | Simulated salted readings in `mehfooz_demo`, for when the Pi is off |
| `tests/` | 31 pytest tests: SHA-256 and RFC 6962 published test vectors, proofs, crash recovery, tamper cases |

## Settings (outside OneDrive and git)

Two environment variables say where the private folders are:
`MEHFOOZ_SECRETS` (default: `mehfooz-secrets` in your home folder) and `MEHFOOZ_PG_DATA` (default: `mehfooz-pg` in your home folder).

| File | Holds |
|---|---|
| `<MEHFOOZ_SECRETS>\chain-core.env` | `DATABASE_URL`, the local Anvil `RPC_URL` + public test key, `CONTRACT_<chain id>` per chain |
| `<MEHFOOZ_SECRETS>\sepolia_test_wallet.env` | Sepolia `RPC_URL` + the **test-only** wallet's `PRIVATE_KEY` (never real money) |
| `<MEHFOOZ_SECRETS>\project_pg_superuser.txt` | the project PostgreSQL admin password |

`.env.example` shows the format. Every command takes `--network anvil` (default) or `--network sepolia`.

## Database (project PostgreSQL server)

- `localhost:5434`, data in `<MEHFOOZ_PG_DATA>\data`; login `mehfooz`; databases `mehfooz` (real) and `mehfooz_demo`.
- Not a Windows service: after a reboot run `.\start_db.ps1` (stop: `.\start_db.ps1 -Stop`).
- Tables: `readings(id, rx_time, oscore_kid, oscore_seq, plain_bytes, json, salt)` (server),
  `custody_events(id, event_type, consignment, gate, operator, event_time, salt)` (`handovers add`),
  `batches`, `batch_leaves`, `handover_seals` (the seal manifest, written by `seal`).
- View it in pgAdmin 4: Register > Server, host `localhost`, port `5434`, user `mehfooz`, database `mehfooz`.

## Bring everything up (after a reboot), PowerShell

```powershell
# 1. database
& "C:\Users\arehm\OneDrive\Desktop\FYP\08 Blockchain\chain-core\start_db.ps1"
# 2. server (software repo), writing salted readings to PostgreSQL
cd "C:\Users\arehm\OneDrive\Desktop\FYP\updated fyp files DEC\FYP SOFTWARE SIDE (repo)"
$env:DATABASE_URL = (Get-Content "$env:MEHFOOZ_SECRETS\chain-core.env" | Select-String '^DATABASE_URL=').Line.Substring(13)
.\.venv\Scripts\python server\server.py
# 3. hop (software repo). Restart the hop whenever you restart the server, or the Pi stays stuck.
.\.venv\Scripts\python server\hop.py
# 4. local chain (starts empty every time: run deploy again after starting it)
$env:Path = "$env:USERPROFILE\.foundry\bin;$env:Path"; anvil
```

## Live demo (chain-core folder)

```powershell
.\.venv\Scripts\python -m chaincore.deploy
.\.venv\Scripts\python -m chaincore.seal --watch --batch-seconds 30      # leave running: a batch every 30 s
.\.venv\Scripts\python -m chaincore.seal --now                           # "seal now", on cue
.\.venv\Scripts\python -m chaincore.handovers add --type GATE_OUT --consignment "https://id.gs1.org/01/09506000134352/21/SN0001" --gate "Warehouse A, Gate 1" --operator "op-07"
.\.venv\Scripts\python -m chaincore.verify                               # all OK (newest readings: NOT ANCHORED)
.\.venv\Scripts\python -m chaincore.verify --prove 10                    # one reading, a few hashes, root on chain
.\.venv\Scripts\python -m chaincore.tamper edit:10 delete:5 insert reorder:12,13 handover:2
.\.venv\Scripts\python -m chaincore.verify --schema tampered_demo        # names every tampered record
```

No Pi? `python -m chaincore.demo_db`, then add `--demo` to `seal`, `verify`, `tamper`, `handovers`.

## Sepolia (public test network) and the RQ3 numbers

```powershell
.\.venv\Scripts\python -m chaincore.deploy --network sepolia
.\.venv\Scripts\python -m chaincore.seal --network sepolia --watch --batch-seconds 60 --batches 6
.\.venv\Scripts\python -m chaincore.report --network sepolia
```

Report Sepolia numbers, not Anvil: Anvil confirms instantly and uses different gas rules (a batch costs
53,572 gas on Anvil but about 142,800 on Sepolia). A batch costs the same gas whatever its size, because only
the 32-byte root is stored, so gas per reading falls as batches grow while the unprotected time rises.

## How the checker decides

- The chain is the proof; the manifest says which readings formed each root.
- A batch root not on chain, or a manifest that no longer rebuilds the root, is a **batch problem**.
- Reading leaf still matches what was sealed -> **OK**; differs -> **CHANGED** (edit, or both rows of a swap,
  because the id is inside the fingerprint); row gone -> **MISSING**; a row inside a sealed id range that was not
  in the batch -> **ADDED**; newer than the last batch -> **NOT ANCHORED** (waiting).
- Hand-over hash on chain -> **OK**; sealed but differs -> **CHANGED**; never sealed -> **NOT ANCHORED**.

## Limits (say these out loud)

- A reading is unprotected until its batch is confirmed (up to `--batch-seconds` plus the confirm time).
  That window is the RQ3 trade-off against gas.
- A change made before sealing is not caught. The server writes the rows and holds the sealing wallet, so a
  dishonest server could change a reading before sealing it: the claim is "a reading cannot be changed quietly
  once sealed". Signatures from the Pi (and from operators' phones for hand-overs) would close that gap.
- An outsider needs the manifest (published with the data) to rebuild a root; the chain alone holds only roots.
- Testnets can be shut down: keep gas units and delays, and keep the Anvil demo for offline use.
