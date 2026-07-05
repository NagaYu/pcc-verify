"""Synthetic fixture builders.

Everything here is constructed from scratch to match Apple's *documented*
formats (PCC Security Guide appendices). No Apple-published fixture data is
used or included — Apple's own sample reports are under a license that
prohibits redistribution, so this project synthesizes structurally faithful
stand-ins instead. Merkle-tree and DER construction below are independent
test-side implementations, so they cross-check the production code rather
than exercising it against itself.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CRYPTEX_SLOT = "5C210D03-972B-433A-AEF7-E68A0249915B"


# --------------------------------------------------------------------------
# tiny independent DER builder (test-side; deliberately separate from _der.py)
# --------------------------------------------------------------------------


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag: bytes, content: bytes) -> bytes:
    return tag + der_len(len(content)) + content


def ia5(text: str) -> bytes:
    return tlv(b"\x16", text.encode())


def octets(payload: bytes) -> bytes:
    return tlv(b"\x04", payload)


def prop(name: str, value: bytes) -> bytes:
    """Image4 property: SEQUENCE { IA5String name, value }."""
    return tlv(b"\x30", ia5(name) + value)


def build_ticket(
    *,
    board: bytes = b"\x02\x01\x2a",  # INTEGER 42
    ecid: bytes = b"\x02\x04\x11\x22\x33\x44",
    nonce: bytes | None = None,
    extra_object: bytes | None = None,
    include_uniq: bool = True,
    include_signature: bool = True,
) -> bytes:
    """A structurally faithful personalized Image4-style manifest.

    Layout: SEQUENCE { IA5 "IM4M", INTEGER 0, SET { properties… }, OCTET
    STRING signature, SEQUENCE certs } with a ``uniq`` property listing the
    personalized tags (ECID, snon, uniq itself).
    """
    nonce = nonce if nonce is not None else octets(b"\xaa" * 8)
    uniq_list = b"ECIDsnonuniq"
    properties = [
        prop("BORD", board),
        prop("ECID", ecid),
        prop("snon", nonce),
    ]
    if include_uniq:
        properties.append(prop("uniq", octets(uniq_list)))
    if extra_object is not None:
        properties.append(extra_object)
    body = tlv(b"\x31", b"".join(properties))
    elements = ia5("IM4M") + b"\x02\x01\x00" + body
    if include_signature:
        elements += octets(b"\x99" * 16) + tlv(b"\x30", octets(b"\x77" * 8))
    return tlv(b"\x30", elements)


def canonical_ticket_expected(
    *, board: bytes = b"\x02\x01\x2a", extra_object: bytes | None = None
) -> bytes:
    """The expected canonical form, built independently: personalized values
    NULLed, signature and certificates dropped."""
    null = b"\x05\x00"
    properties = [
        prop("BORD", board),
        prop("ECID", null),
        prop("snon", null),
        prop("uniq", null),
    ]
    if extra_object is not None:
        properties.append(extra_object)
    body = tlv(b"\x31", b"".join(properties))
    return tlv(b"\x30", ia5("IM4M") + b"\x02\x01\x00" + body)


def release_der(ap_canonical: bytes, cryptex_canonicals: list[bytes]) -> bytes:
    encoded = sorted(octets(c) for c in set(cryptex_canonicals))
    return tlv(b"\x30", b"\x02\x01\x01" + octets(ap_canonical) + tlv(b"\x31", b"".join(encoded)))


# --------------------------------------------------------------------------
# tiny independent RFC 9162 Merkle tree (test-side)
# --------------------------------------------------------------------------


def mth(leaves: list[bytes]) -> bytes:
    """Merkle tree head per RFC 9162 section 2.1.1 (leaves are raw entries)."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1
    while k * 2 < n:
        k *= 2
    return hashlib.sha256(b"\x01" + mth(leaves[:k]) + mth(leaves[k:])).digest()


def inclusion_path(m: int, leaves: list[bytes]) -> list[bytes]:
    """PATH(m, D) per RFC 9162 section 2.1.3.1."""
    n = len(leaves)
    if n <= 1:
        return []
    k = 1
    while k * 2 < n:
        k *= 2
    if m < k:
        return [*inclusion_path(m, leaves[:k]), mth(leaves[k:])]
    return [*inclusion_path(m - k, leaves[k:]), mth(leaves[:k])]


# --------------------------------------------------------------------------
# protobuf builders (test-side)
# --------------------------------------------------------------------------


def pb_varint(value: int) -> bytes:
    value &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def pb_field_varint(num: int, value: int) -> bytes:
    return pb_varint(num << 3) + pb_varint(value)


def pb_field_bytes(num: int, value: bytes) -> bytes:
    return pb_varint(num << 3 | 2) + pb_varint(len(value)) + value


def at_leaf_node_bytes(data_hash: bytes, expiry_ms: int, leaf_type: int = 1) -> bytes:
    """ChangeLogNodeV2 { value = TLS-encoded ATLeafData }."""
    leaf = (
        bytes([1, leaf_type, 0])  # version=1, type, empty description
        + bytes([len(data_hash)])
        + data_hash
        + expiry_ms.to_bytes(8, "big")
        + b"\x00\x00"  # empty extensions vector
    )
    return pb_field_bytes(1, leaf)


def log_head_pb(
    *,
    log_size: int,
    root: bytes,
    revision: int = 7,
    tree_id: int = 424242,
    log_type: int = 5,
    application: int = 5,
    timestamp_ms: int = 1_770_000_000_000,
) -> bytes:
    return (
        pb_field_varint(1, 1_700_000_000_000)
        + pb_field_varint(2, log_size)
        + pb_field_bytes(3, root)
        + pb_field_varint(4, revision)
        + pb_field_varint(5, log_type)
        + pb_field_varint(6, application)
        + pb_field_varint(7, tree_id)
        + pb_field_varint(8, timestamp_ms)
    )


# --------------------------------------------------------------------------
# the synthetic log + report ecosystem
# --------------------------------------------------------------------------


@dataclass
class SyntheticLog:
    private_key: ec.EllipticCurvePrivateKey
    spki: bytes
    spki_hash: bytes
    leaves: list[bytes]  # raw ChangeLogNodeV2 entries
    tree_id: int

    def signed_log_head(self, log_size: int | None = None) -> tuple[bytes, bytes]:
        # cached so JSON and protobuf bundles for the same log carry identical
        # bytes (ECDSA signing is randomized per call)
        size = log_size if log_size is not None else len(self.leaves)
        cache = getattr(self, "_slh_cache", None)
        if cache is None:
            cache = {}
            object.__setattr__(self, "_slh_cache", cache)
        if size not in cache:
            head = log_head_pb(log_size=size, root=mth(self.leaves[:size]), tree_id=self.tree_id)
            cache[size] = (head, self.private_key.sign(head, ec.ECDSA(hashes.SHA256())))
        return cache[size]

    def proof_for(self, index: int) -> list[bytes]:
        return inclusion_path(index, self.leaves)


def make_synthetic_log(release_digests: list[bytes], tree_id: int = 424242) -> SyntheticLog:
    key = ec.generate_private_key(ec.SECP256R1())
    spki = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    # pad the log with unrelated leaves so proofs have real paths
    leaves = [at_leaf_node_bytes(hashlib.sha256(bytes([i])).digest(), 2**63) for i in range(5)]
    leaves += [at_leaf_node_bytes(d, 1_900_000_000_000) for d in release_digests]
    return SyntheticLog(
        private_key=key,
        spki=spki,
        spki_hash=hashlib.sha256(spki).digest(),
        leaves=leaves,
        tree_id=tree_id,
    )


def json_bundle(
    log: SyntheticLog,
    leaf_index: int,
    ap_ticket: bytes,
    cryptex_manifests: list[bytes],
    *,
    tamper_root: bool = False,
) -> str:
    head, signature = log.signed_log_head()
    if tamper_root:
        head = head.replace(mth(log.leaves), b"\x00" * 32)
        signature = log.private_key.sign(head, ec.ECDSA(hashes.SHA256()))
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    bundle = {
        "sepAttestation": b64(b"\x01" * 4),
        "apTicket": b64(ap_ticket),
        "sealedHashes": {
            "slots": {
                CRYPTEX_SLOT: {
                    "hashAlg": "HASH_ALG_SHA384",
                    "entries": [
                        {
                            "flags": 10,
                            "digest": b64(b"\x02" * 48),
                            "cryptex": {"image4Manifest": b64(m)},
                        }
                        for m in cryptex_manifests
                    ]
                    + [{"flags": 14, "digest": b64(b"\x03" * 48), "cryptexSalt": {}}],
                }
            }
        },
        "provisioningCertificateChain": [b64(b"\x04" * 8)],
        "appData": b64(b"\x05" * 8),
        "keyExpiration": "2026-12-31T00:00:00Z",
        "transparencyProofs": {
            "proofs": {
                "inclusionProof": {
                    "logType": "AT_LOG",
                    "slh": {
                        "object": b64(head),
                        "signature": {
                            "signature": b64(signature),
                            "signingKeySPKIHash": b64(log.spki_hash),
                            "algorithm": "ECDSA_SHA256",
                        },
                    },
                    "hashesOfPeersInPathToRoot": [b64(h) for h in log.proof_for(leaf_index)],
                    "nodeBytes": b64(log.leaves[leaf_index]),
                    "nodePosition": str(leaf_index),
                    "nodeType": "ATL_NODE",
                }
            }
        },
    }
    return json.dumps(bundle)


def protobuf_bundle(
    log: SyntheticLog, leaf_index: int, ap_ticket: bytes, cryptex_manifests: list[bytes]
) -> str:
    head, signature = log.signed_log_head()
    sig_msg = (
        pb_field_bytes(1, signature) + pb_field_bytes(2, log.spki_hash) + pb_field_varint(3, 1)
    )
    slh = pb_field_bytes(1, head) + pb_field_bytes(2, sig_msg)
    log_entry = (
        pb_field_varint(1, 5)
        + pb_field_bytes(2, slh)
        + b"".join(pb_field_bytes(3, h) for h in log.proof_for(leaf_index))
        + pb_field_bytes(4, log.leaves[leaf_index])
        + pb_field_varint(5, leaf_index)
        + pb_field_varint(6, 7)
    )
    proofs = pb_field_bytes(1, pb_field_bytes(1, log_entry))
    entries = b"".join(
        pb_field_bytes(
            2,
            pb_field_varint(1, 10)
            + pb_field_bytes(2, b"\x02" * 48)
            + pb_field_bytes(3, pb_field_bytes(1, m)),
        )
        for m in cryptex_manifests
    )
    entries += pb_field_bytes(2, pb_field_varint(1, 14) + pb_field_bytes(4, b""))
    ledger = pb_field_bytes(
        1, pb_field_bytes(1, CRYPTEX_SLOT.encode()) + pb_field_bytes(2, entries)
    )
    bundle = (
        pb_field_bytes(1, b"\x01" * 4)
        + pb_field_bytes(2, ap_ticket)
        + pb_field_bytes(3, ledger)
        + pb_field_bytes(4, b"\x04" * 8)
        + pb_field_bytes(5, b"\x05" * 8)
        + pb_field_bytes(8, proofs)
    )
    return base64.b64encode(bundle).decode()


def report_json(
    pcc_nodes: list[dict],  # type: ignore[type-arg]
    model_requests: list[dict] | None = None,  # type: ignore[type-arg]
    request_timestamp: float = 1_780_000_000.5,
) -> dict:  # type: ignore[type-arg]
    return {
        "modelRequests": model_requests
        or [
            {
                "timestamp": request_timestamp,
                "identifier": "11111111-2222-3333-4444-555555555555",
                "prompt": "synthetic",
                "response": "synthetic",
                "model": "com.example.model.base",
                "modelVersion": "1.0",
                "clientIdentifier": "com.example.client",
                "executionEnvironment": "PrivateCloudCompute",
            }
        ],
        "privateCloudComputeRequests": [
            {
                "timestamp": request_timestamp,
                "requestId": "60D4A061-0000-0000-0000-000000000000",
                "pipelineKind": "tie-cloudboard-apple-com",
                "pipelineParameters": json.dumps({"model": "com.example.model.base"}),
                "nodes": pcc_nodes,
            }
        ],
    }


@pytest.fixture
def synthetic_world():
    """A coherent log + verified bundle: (log, report_dict, release_digest)."""
    ap = build_ticket(ecid=b"\x02\x04\xde\xad\xbe\xef")
    cryptexes = [build_ticket(board=b"\x02\x01\x07"), build_ticket(board=b"\x02\x01\x08")]
    digest = hashlib.sha256(
        release_der(
            canonical_ticket_expected(),
            [
                canonical_ticket_expected(board=b"\x02\x01\x07"),
                canonical_ticket_expected(board=b"\x02\x01\x08"),
            ],
        )
    ).digest()
    log = make_synthetic_log([digest])
    leaf_index = len(log.leaves) - 1
    node = {
        "node": base64.b64encode(b"\x0a" * 32).decode(),
        "nodeState": "Validated",
        "attestationBundle": json_bundle(log, leaf_index, ap, cryptexes),
        "requestExecutionLogFinalized": True,
    }
    return log, report_json([node]), digest
