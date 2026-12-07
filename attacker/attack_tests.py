"""Attack tests for the testbed. Our own devices only (laptop hop + server, Pi node).

Needs server.py and hop.py running on the laptop and node.py running on the Pi.
Run:  .venv\\Scripts\\python attacker\\attack_tests.py

1. tamper       hop flips 1 bit of the next request          -> server: rejected (tag check)
2. replay       hop resends a request from this session      -> server: rejected (replay window)
3. plaintext    unencrypted POST through the hop             -> server: 4.01 OSCORE required
4. rogue node   EDHOC with a key the server never allowed    -> server: handshake refused
5. old session  restart the Pi node (new handshake), then replay a request captured before
                                                             -> server: rejected (no session key)
"""
import asyncio
import json
import os
import subprocess
import time
import urllib.request

import aiocoap
import cbor2
from aiocoap.edhoc import CoseKeyForEdhoc, EdhocCredentials

import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))  # shared code
import edhoc_creds

SERVER, HOP = "http://127.0.0.1:8080", "http://127.0.0.1:8081"


def get(url):
    return json.load(urllib.request.urlopen(url))


def post(path):
    return json.load(urllib.request.urlopen(urllib.request.Request(HOP + path, method="POST")))


def counts():
    return get(SERVER + "/api/state")["counts"]


def diff(before, after):
    return {k: after[k] - before[k] for k in after if after[k] != before[k]}


def report(name, expect_key, d):
    ok = d.get(expect_key, 0) >= 1
    print(f"{'PASS' if ok else 'FAIL'}  {name:<12} counters changed: {d}")
    return ok


async def plaintext():
    ctx = await aiocoap.Context.create_client_context()
    r = await ctx.request(aiocoap.Message(code=aiocoap.POST, uri="coap://127.0.0.1:5683/log",
                                          payload=b'{"temp_a_c": 99}')).response
    await ctx.shutdown()
    return r.code


async def rogue():
    """A node with its own valid-looking key that is not on the server's allowed list."""
    key = CoseKeyForEdhoc.generate()
    creds = EdhocCredentials(suite=edhoc_creds.SUITE, method=edhoc_creds.METHOD, own_cred_style="by-value",
                             own_cred=key.as_ccs(kid=b"\x0c", subject="rogue-truck"),
                             private_key=key.secret_to_map(),
                             peer_cred=cbor2.load(open(os.path.join(edhoc_creds.DIR, "server.ccs"), "rb")))
    ctx = await aiocoap.Context.create_client_context()
    ctx.client_credentials["coap://127.0.0.1/*"] = creds
    try:
        r = await asyncio.wait_for(ctx.request(aiocoap.Message(
            code=aiocoap.POST, uri="coap://127.0.0.1/log", payload=b'{"temp_a_c": 99}')).response, 10)
        result = f"got {r.code}"
    except Exception as e:
        result = f"{type(e).__name__}"
    await ctx.shutdown()
    return result


def main():
    results = []

    b = counts(); post("/tamper"); time.sleep(7)
    results.append(report("tamper", "tampered", diff(b, counts())))

    b = counts(); msg = post("/replay")["msg"]; time.sleep(1)
    results.append(report("replay", "replayed", diff(b, counts())) and print(f"      hop: {msg}") is None)

    b = counts(); code = asyncio.run(plaintext()); time.sleep(0.5)
    results.append(report("plaintext", "unprotected", diff(b, counts())) and print(f"      answer: {code}") is None)

    b = counts(); res = asyncio.run(rogue()); time.sleep(0.5)
    results.append(report("rogue node", "edhoc_failed", diff(b, counts())) and print(f"      rogue client: {res}") is None)

    # old session: capture is the node's last request; restart node -> new handshake -> replay old capture
    time.sleep(6)
    subprocess.run(["ssh", "mehfooz-node", "systemctl --user restart mehfooz-node"], check=True)
    time.sleep(12)  # node does a fresh handshake and sends at least one log
    b = counts(); msg = post("/replay_old")["msg"]; time.sleep(1)
    results.append(report("old session", "no_session", diff(b, counts())) and print(f"      hop: {msg}") is None)

    print(f"\n{sum(results)}/{len(results)} attacks rejected as expected")


if __name__ == "__main__":
    main()
