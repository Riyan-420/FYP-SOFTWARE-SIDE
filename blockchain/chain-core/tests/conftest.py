import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import secrets  # noqa: E402

import psycopg2  # noqa: E402
import pytest  # noqa: E402
from psycopg2 import sql  # noqa: E402

from chaincore import config  # noqa: E402


@pytest.fixture
def schema_dsn():
    """Factory: each call makes a fresh throwaway schema in DATABASE_URL's database and returns a DSN
    whose `readings` table is inside it. Schemas are dropped at the end of the test."""
    base = config.demo_url(config.database_url())   # always mehfooz_demo, never the real database
    made = []

    def make():
        name = "t_" + secrets.token_hex(6)
        con = psycopg2.connect(base)
        with con, con.cursor() as cur:
            cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(name)))
        con.close()
        made.append(name)
        return config.with_schema(base, name)

    yield make
    con = psycopg2.connect(base)
    with con, con.cursor() as cur:
        for name in made:
            cur.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(name)))
    con.close()
