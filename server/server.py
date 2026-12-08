"""Mehfooz Cargo testbed: server (part 3 of the architecture slide).

- CoAP + OSCORE endpoint on 127.0.0.1:5684 (only the hop talks to it).
- Decrypts each log, rejects tampered / replayed / unprotected ones, stores good ones in SQLite.
- If DATABASE_URL is set (PostgreSQL DSN), also stores each good log in PostgreSQL table `readings`
  with a server id, the OSCORE key id + sequence number and a random salt, for blockchain sealing (Req3, chain-core).
  The password stays in the environment, never in this repo. Without DATABASE_URL nothing changes.
- Web dashboard on http://127.0.0.1:8080 (laptop only).

Run:  .venv\\Scripts\\python server\\server.py
"""
import asyncio
import json
import logging
import os
import sqlite3
import time
from collections import deque

import aiocoap
import aiocoap.resource as resource
from aiocoap import oscore, edhoc
from aiocoap.credentials import CredentialsMap

import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))  # shared code
import edhoc_creds
from aiocoap.oscore_sitewrapper import OscoreSiteWrapper
from aiocoap.transports.oscore import OSCOREAddress
from aiohttp import web

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
COAP_BIND = ("127.0.0.1", 5684)
WEB_PORT = 8080
DB = os.path.join(ROOT, "data", "readings.db")   # git-ignored

log = logging.getLogger("mehfooz.server")

# PostgreSQL table read by chain-core (Req3). Same columns as chain-core/chaincore/records.py TABLE.
# salt: 16 random bytes (hex) made here once per reading and kept forever; it goes into the reading's
# SHA-256 fingerprint so nobody can guess a reading and match it against the public chain.
PG_TABLE = """CREATE TABLE IF NOT EXISTS readings (
    id SERIAL PRIMARY KEY, rx_time FLOAT8, oscore_kid TEXT, oscore_seq BIGINT,
    plain_bytes INTEGER, json TEXT, salt TEXT NOT NULL)"""


class State:
    def __init__(self):
        self.readings = deque(maxlen=200)
        self.counts = {"accepted": 0, "tampered": 0, "replayed": 0, "undecodable": 0,
                       "unprotected": 0, "echo_challenge": 0, "edhoc_ok": 0, "edhoc_failed": 0,
                       "no_session": 0}
        self.events = deque(maxlen=50)  # security events, newest last
        self.started = time.time()
        os.makedirs(os.path.dirname(DB), exist_ok=True)
        self.db = sqlite3.connect(DB)
        self.db.execute("CREATE TABLE IF NOT EXISTS readings (rx_time REAL, plain_bytes INTEGER, json TEXT)")
        self.pg = None
        self.oscore_by_token = {}   # token -> {"kid", "seq"} of the request being handled
        self.pg_dsn = os.environ.get("DATABASE_URL")
        if self.pg_dsn:
            self.pg_connect()
            log.info("also storing readings in PostgreSQL (%s)", self.pg_dsn.rsplit("@", 1)[-1])

    def pg_connect(self):
        import psycopg2   # only needed when PostgreSQL is used
        self.pg = psycopg2.connect(self.pg_dsn)
        self.pg.autocommit = True
        with self.pg.cursor() as cur:
            cur.execute(PG_TABLE)

    def store_pg(self, now, plain_bytes, reading_json, oscore_info):
        if not self.pg_dsn:
            return
        if not oscore_info:
            self.event("db", "OSCORE key id / sequence number not found for this reading: stored without them")
        import secrets
        row = (now, oscore_info.get("kid"), oscore_info.get("seq"), plain_bytes, reading_json, secrets.token_hex(16))
        for attempt in (1, 2):   # second try after reconnecting (e.g. the database was restarted)
            try:
                if self.pg is None or self.pg.closed:
                    self.pg_connect()
                with self.pg.cursor() as cur:
                    cur.execute("INSERT INTO readings (rx_time, oscore_kid, oscore_seq, plain_bytes, json, salt)"
                                " VALUES (%s, %s, %s, %s, %s, %s)", row)
                return
            except Exception as e:   # never let the database stop the CoAP server
                self.pg = None
                if attempt == 2:
                    self.event("db", f"PostgreSQL write failed: {type(e).__name__}: {e}")

    def event(self, kind, detail):
        self.events.append({"t": time.time(), "kind": kind, "detail": detail})
        log.warning("%s: %s", kind, detail)


def count_security(state, creds):
    """Observe aiocoap's own checks so every accept/reject is counted on the dashboard.
    The OSCORE/EDHOC checks themselves are aiocoap's and lakers'; this only records outcomes."""
    original = oscore.CanUnprotect.unprotect

    # aiocoap 0.4.17 bug: EDHOC session contexts lack `echo_recovery`, so a replayed request
    # crashes CanUnprotect.unprotect (AttributeError -> 5.00) instead of raising ReplayError.
    # None = "no Echo recovery for this context", which makes aiocoap reject the replay cleanly.
    if not hasattr(edhoc.EdhocResponderContext, "echo_recovery"):
        edhoc.EdhocResponderContext.echo_recovery = None

    # EDHOC handshakes: success (with who) and failure (unknown key)
    orig_m3 = edhoc.EdhocResponderContext._offer_message_3

    def offer_message_3(self, message_3):
        was_incomplete = self._incomplete
        try:
            out = orig_m3(self, message_3)
        except Exception as e:
            state.counts["edhoc_failed"] += 1
            state.event("edhoc-fail", f"handshake refused: node identity not on the allowed list ({type(e).__name__})")
            raise
        if was_incomplete:
            state.counts["edhoc_ok"] += 1
            who = ", ".join(c.lstrip(":") for c in self.authenticated_claims) or "?"
            # The newest session replaces this node's older ones (aiocoap keeps them all,
            # and only ~47 session ids exist), so old session keys stop working at once.
            old = [k for k, v in creds.items() if isinstance(v, edhoc.EdhocResponderContext)
                   and v is not self and not v._incomplete
                   and v.authenticated_claims == self.authenticated_claims]
            for k in old:
                del creds[k]
            state.event("edhoc", f"handshake OK with {who}: fresh OSCORE keys for this session"
                        + (f" (old session dropped)" if old else ""))
        return out
    edhoc.EdhocResponderContext._offer_message_3 = offer_message_3

    orig_find = creds.find_oscore

    def find_oscore(unprotected):
        try:
            return orig_find(unprotected)
        except KeyError:
            state.counts["no_session"] += 1
            state.event("no-session", "rejected: no session key for this sender (old or unknown session)")
            raise
    creds.find_oscore = find_oscore

    def unprotect(self, message, *args, **kwargs):
        try:
            result = original(self, message, *args, **kwargs)
        except aiocoap.error.RenderableError:
            # aiocoap's 4.01 Echo challenge: normal on first contact after a server restart
            state.counts["echo_challenge"] += 1
            state.event("echo", "first contact after restart: server asked the node to prove freshness (Echo)")
            raise
        except oscore.ReplayError:
            state.counts["replayed"] += 1
            state.event("replay", "rejected: this sequence number was already used (replay window)")
            raise
        except oscore.ProtectionInvalid:
            state.counts["tampered"] += 1
            state.event("tamper", "rejected: authentication tag check failed (message was changed)")
            raise
        except oscore.DecodeError:
            state.counts["undecodable"] += 1
            state.event("decode", "rejected: OSCORE/COSE structure could not be decoded")
            raise
        # Remember who sent it and its OSCORE sequence number (partial IV) on the decrypted message,
        # so LogResource can store them. The seq restarts at every new EDHOC session, so it is kept
        # together with the key id (kid) of that session.
        # aiocoap's Site hands render_post a COPY of this message, so remember the values by token
        # (a copy keeps the token). Kept small: only the latest few are needed.
        unprotected_msg, request_id = result
        state.oscore_by_token[bytes(unprotected_msg.token)] = {
            "kid": bytes(request_id.kid).hex(),
            "seq": int.from_bytes(request_id.partial_iv, "big"),
        }
        while len(state.oscore_by_token) > 64:
            state.oscore_by_token.pop(next(iter(state.oscore_by_token)))
        return result

    oscore.CanUnprotect.unprotect = unprotect


class LogResource(resource.Resource):
    def __init__(self, state):
        super().__init__()
        self.state = state

    async def render_post(self, request):
        if not isinstance(request.remote, OSCOREAddress):
            self.state.counts["unprotected"] += 1
            self.state.event("plain", "rejected: unencrypted request (no OSCORE)")
            return aiocoap.Message(code=aiocoap.UNAUTHORIZED, payload=b"OSCORE required")
        try:
            reading = json.loads(request.payload)
        except ValueError:
            return aiocoap.Message(code=aiocoap.BAD_REQUEST, payload=b"bad JSON")
        now = time.time()
        entry = {"rx": now, "reading": reading, "plain_bytes": len(request.payload)}
        self.state.readings.append(entry)
        self.state.counts["accepted"] += 1
        self.state.db.execute("INSERT INTO readings VALUES (?,?,?)",
                              (now, len(request.payload), json.dumps(reading)))
        self.state.db.commit()
        self.state.store_pg(now, len(request.payload), json.dumps(reading),
                            self.state.oscore_by_token.pop(bytes(request.token), {}))
        return aiocoap.Message(code=aiocoap.CHANGED, payload=b"stored")


async def start_coap(state):
    creds = CredentialsMap()
    # Server's own EDHOC identity. The site wrapper looks it up by the URI the request arrived on,
    # which through the hop is the loopback address; the LAN name is listed too.
    for origin in (f"coap://{COAP_BIND[0]}:{COAP_BIND[1]}/*", "coap://192.168.1.101/*"):
        creds[origin] = edhoc_creds.own("server")
    # Allowed truck nodes (public credentials only)
    creds[":truck-01"] = edhoc_creds.peer_only("node")
    count_security(state, creds)
    root = resource.Site()
    root.add_resource(["log"], LogResource(state))
    site = OscoreSiteWrapper(root, creds)
    return await aiocoap.Context.create_server_context(site, bind=COAP_BIND, server_credentials=creds)


def make_web(state):
    app = web.Application()

    async def index(_):
        return web.FileResponse(os.path.join(ROOT, "webapp", "dashboard", "index.html"))

    async def api_state(_):
        return web.json_response({
            "uptime": time.time() - state.started,
            "counts": state.counts,
            "readings": list(state.readings)[-60:],
            "events": list(state.events)[-20:],
        })

    app.router.add_get("/", index)
    app.router.add_get("/api/state", api_state)
    return app


async def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    logging.getLogger("aiohttp.access").setLevel(logging.WARNING)
    state = State()
    await start_coap(state)
    runner = web.AppRunner(make_web(state))
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", WEB_PORT).start()
    log.info("CoAP+OSCORE on %s:%s, dashboard on http://127.0.0.1:%s", *COAP_BIND, WEB_PORT)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
