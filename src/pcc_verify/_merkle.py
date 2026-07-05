"""Merkle inclusion-proof verification for the PCC transparency log.

Apple: "We constructed PCC's transparency log by using Merkle trees, similar to
[RFC 9162 section 2.1.1]" — PCC Security Guide, "Appendix: Transparency Log":
https://security.apple.com/documentation/private-cloud-compute/appendix_transparencylog

Confirmed empirically against Apple-published attestation-bundle data (see
docs/FEASIBILITY.md): the leaf hash is ``SHA-256(0x00 || nodeBytes)`` and
interior nodes are ``SHA-256(0x01 || left || right)``, exactly the RFC 6962/9162
hashing scheme, with ``nodePosition`` as the 0-based leaf index and
``LogHead.logSize`` as the tree size. ``hashesOfPeersInPathToRoot`` is "ordered
with leaf at position 0, root-1 at end" (same appendix).

This module implements the standard inclusion-proof verification algorithm of
RFC 9162 section 2.1.3.2; it contains no Apple code.
"""

from __future__ import annotations

import hashlib

__all__ = ["leaf_hash", "root_from_inclusion_proof"]


def leaf_hash(node_bytes: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + node_bytes).digest()


def root_from_inclusion_proof(
    leaf: bytes, index: int, tree_size: int, path: list[bytes]
) -> bytes | None:
    """Compute the root implied by an inclusion proof, or ``None`` if malformed.

    ``leaf`` is the leaf *hash* (see :func:`leaf_hash`); ``index`` the 0-based
    leaf position; ``tree_size`` the number of leaves; ``path`` the peer hashes
    ordered from the leaf level upward.
    """
    if index < 0 or index >= tree_size or tree_size <= 0:
        return None
    fn, sn = index, tree_size - 1
    result = leaf
    for peer in path:
        if len(peer) != 32:
            return None
        if sn == 0:
            return None  # path longer than the tree height
        if fn & 1 or fn == sn:
            result = hashlib.sha256(b"\x01" + peer + result).digest()
            if not fn & 1:
                while True:
                    fn >>= 1
                    sn >>= 1
                    if fn & 1 or fn == 0:
                        break
        else:
            result = hashlib.sha256(b"\x01" + result + peer).digest()
        fn >>= 1
        sn >>= 1
    return result if sn == 0 else None
