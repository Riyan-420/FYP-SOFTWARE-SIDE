"""Settings: DATABASE_URL, RPC_URL, PRIVATE_KEY and one contract address per chain. Nothing secret is printed.

Where settings live (a private folder outside any cloud-synced or git folder, so keys never leave the laptop):
    <MEHFOOZ_SECRETS>/chain-core.env           DATABASE_URL + the local Anvil chain (+ contract addresses)
    <MEHFOOZ_SECRETS>/sepolia_test_wallet.env  RPC_URL + PRIVATE_KEY of the TEST-ONLY Sepolia wallet
MEHFOOZ_SECRETS is an environment variable; default: a "mehfooz-secrets" folder in your home folder.
chain-core/.env is only read if the secrets file does not exist.
Real environment variables always win over the files.

Contract addresses are stored per chain (CONTRACT_31337 for Anvil, CONTRACT_11155111 for Sepolia), so
deploying on one network never overwrites the other.
"""
import os
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

HERE = Path(__file__).resolve().parent.parent          # chain-core/
SECRETS = Path(os.environ.get("MEHFOOZ_SECRETS") or Path.home() / "mehfooz-secrets")
NETWORK_FILES = {"sepolia": "sepolia_test_wallet.env"}
DEMO_DB_NAME = "mehfooz_demo"


def env_file() -> Path:
    f = SECRETS / "chain-core.env"
    return f if f.exists() else HERE / ".env"


def _read(path: Path) -> dict:
    out = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
    return out


def load_env():
    for k, v in _read(env_file()).items():
        os.environ.setdefault(k, v)


def use_network(name: str | None):
    """anvil (default): RPC_URL / PRIVATE_KEY from chain-core.env. sepolia: from the test-wallet file."""
    load_env()
    if name and name != "anvil":
        f = SECRETS / NETWORK_FILES[name]
        if not f.exists():
            raise SystemExit(f"{f} not found: it holds the {name} RPC_URL and test-wallet PRIVATE_KEY")
        for k, v in _read(f).items():
            if k in ("RPC_URL", "PRIVATE_KEY"):
                os.environ[k] = v


def get(name, default=None, required=False):
    load_env()
    v = os.environ.get(name) or default
    if required and not v:
        raise SystemExit(f"{name} is not set: put it in {env_file()}")
    return v


def save(values: dict):
    """Write KEY=value lines into the settings file (replacing existing keys)."""
    f = env_file()
    text = f.read_text(encoding="utf-8") if f.exists() else ""
    for k, v in values.items():
        if re.search(rf"^{k}=.*$", text, flags=re.M):
            text = re.sub(rf"^{k}=.*$", f"{k}={v}", text, flags=re.M)
        else:
            text = text.rstrip("\n") + f"\n{k}={v}\n"
        os.environ[k] = str(v)
    f.write_text(text, encoding="utf-8")


def contract_for(chain_id: int):
    return get(f"CONTRACT_{chain_id}"), int(get(f"CONTRACT_BLOCK_{chain_id}", 0))


def add_net_args(ap):
    ap.add_argument("--network", choices=["anvil", "sepolia"], default="anvil",
                    help="anvil = local chain (default), sepolia = public test network")


def database_url(cli_value=None) -> str:
    """PostgreSQL DSN, e.g. postgresql://user:pass@localhost:5434/mehfooz"""
    return cli_value or get("DATABASE_URL", required=True)


def demo_url(dsn: str) -> str:
    """Same server and credentials as dsn, but database mehfooz_demo. The real database is never used by the demo."""
    p = urlsplit(dsn)
    return urlunsplit(p._replace(path="/" + DEMO_DB_NAME))


def add_db_args(ap):
    """--db / --demo / --schema, the same on seal, verify, tamper and report."""
    ap.add_argument("--db", help="PostgreSQL DSN (default DATABASE_URL = the real server data)")
    ap.add_argument("--demo", action="store_true", help="use the demo database mehfooz_demo instead")
    ap.add_argument("--schema", help="use the tables inside this schema (e.g. a tampered copy)")


def resolve_db(args) -> str:
    dsn = database_url(getattr(args, "db", None))
    if getattr(args, "demo", False):
        dsn = demo_url(dsn)
    if getattr(args, "schema", None):
        dsn = with_schema(dsn, args.schema)
    return dsn


def with_schema(dsn: str, schema: str) -> str:
    """Same DSN, but unqualified table names resolve inside `schema` (tests and the tampered copy)."""
    sep = "&" if "?" in dsn else "?"
    return f"{dsn}{sep}options=-csearch_path%3D{schema}"
