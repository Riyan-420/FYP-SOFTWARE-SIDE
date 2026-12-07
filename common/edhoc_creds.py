"""EDHOC (RFC 9528) identities for the testbed, shared by server.py and node.py.

Each side has a long-term P-256 key pair. The public half is wrapped in a CCS
(CWT Claims Set) with a key id. EDHOC method 3 = both sides authenticate with
static Diffie-Hellman keys; cipher suite 2 = AES-CCM-16-64-128, SHA-256, P-256.
The handshake gives fresh OSCORE keys for every session (forward secrecy from the
ephemeral keys). No shared secret is stored anywhere.

Make keys once on the laptop:  python common/edhoc_creds.py
  keys/edhoc/node.key     -> copy to the Pi, then delete from the laptop
  keys/edhoc/server.key   -> stays on the laptop
  keys/edhoc/node.ccs, server.ccs -> public credentials, both sides
"""
import os
import sys

import cbor2
from aiocoap.edhoc import CoseKeyForEdhoc, EdhocCredentials

HERE = os.path.dirname(os.path.abspath(__file__))
DIR = os.path.join(HERE, "..", "keys", "edhoc")   # <repo>/keys/edhoc, git-ignored
SUITE, METHOD = 2, 3
IDENTITIES = {"node": (b"\x0a", "truck-01"), "server": (b"\x0b", "mehfooz-server")}


def _load(name):
    with open(os.path.join(DIR, name), "rb") as f:
        return cbor2.load(f)


class SessionEdhocCredentials(EdhocCredentials):
    """Client credentials that keep the EDHOC session between requests.

    aiocoap 0.4.17 bug (transports/oscore.py, request path): it checks
    `secctx._established_context` but stores into `self._established_context`
    (the transport), so every request runs a brand-new EDHOC handshake. We cache
    the established OSCORE context here instead, and drop it on rekey()."""

    _session = None

    async def establish_context(self, **kwargs):
        if self._session is None:
            self._session = await super().establish_context(**kwargs)
        return self._session

    def rekey(self):
        """Forget the session; the next request runs a fresh handshake (new keys)."""
        self._session = None


def own(name, peer=None):
    """Credentials for `name` (has its private key). Client side names its `peer`;
    the server leaves it out and lists allowed nodes with peer_only()."""
    cls = SessionEdhocCredentials if peer else EdhocCredentials
    return cls(suite=SUITE, method=METHOD, own_cred_style="by-key-id",
                            own_cred=_load(f"{name}.ccs"), private_key=_load(f"{name}.key"),
                            peer_cred=_load(f"{peer}.ccs") if peer else None)


def peer_only(peer):
    """Server-side entry that says: this peer is allowed (public credential only)."""
    return EdhocCredentials(suite=SUITE, method=METHOD, peer_cred=_load(f"{peer}.ccs"))


def make():
    os.makedirs(DIR, exist_ok=True)
    for name, (kid, subject) in IDENTITIES.items():
        if os.path.exists(os.path.join(DIR, f"{name}.key")):
            sys.exit(f"{name}.key exists; refusing to overwrite")
        key = CoseKeyForEdhoc.generate()
        fd = os.open(os.path.join(DIR, f"{name}.key"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with open(fd, "wb") as f:
            cbor2.dump(key.secret_to_map(), f)
        with open(os.path.join(DIR, f"{name}.ccs"), "wb") as f:
            cbor2.dump(key.as_ccs(kid=kid, subject=subject), f)
        print(f"{name}: kid {kid.hex()} subject {subject}")


if __name__ == "__main__":
    make()
