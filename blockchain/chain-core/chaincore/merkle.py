"""Merkle tree exactly as RFC 6962 (Certificate Transparency), section 2.1, with SHA-256.

    leaf hash  = SHA-256(0x00 || record bytes)
    node hash  = SHA-256(0x01 || left || right)
    root of n leaves: split at k = the largest power of two smaller than n; root = node(root(left k), root(rest))

The 0x00 / 0x01 prefixes stop anyone passing a pair of hashes off as a record. An odd last leaf is never
duplicated (duplicating it would let two different lists of records give the same root).
Leaves stay in the order given (record id order): order matters for the root.

audit_path / root_from_path let anyone check ONE record against the on-chain root with about log2(n) hashes,
without seeing the other records.
"""
import hashlib


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def leaf_hash(data: bytes) -> bytes:
    return sha256(b"\x00" + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def root(leaves: list[bytes]) -> bytes:
    """Root over already-hashed leaves (use leaf_hash on each record first). Empty list = SHA-256 of nothing."""
    n = len(leaves)
    if n == 0:
        return sha256(b"")
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(root(leaves[:k]), root(leaves[k:]))


def audit_path(index: int, leaves: list[bytes]) -> list[bytes]:
    """The sibling hashes needed to rebuild the root from leaf `index` (RFC 6962 2.1.1)."""
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError(index)
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return audit_path(index, leaves[:k]) + [root(leaves[k:])]
    return audit_path(index - k, leaves[k:]) + [root(leaves[:k])]


def root_from_path(leaf: bytes, index: int, size: int, path: list[bytes]) -> bytes:
    """Rebuild the root from one leaf, its position, the tree size and its audit path (RFC 9162 2.1.3.2)."""
    if not 0 <= index < size:
        raise IndexError(index)
    fn, sn, h = index, size - 1, leaf
    for p in path:
        if sn == 0:
            raise ValueError("audit path too long")
        if fn & 1 or fn == sn:
            h = node_hash(p, h)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            h = node_hash(h, p)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError("audit path too short")
    return h
