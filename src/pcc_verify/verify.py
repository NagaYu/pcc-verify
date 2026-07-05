"""Cross-reference parsed PCC requests against Apple's transparency log.

Per node with attestation data, the checks are (in order):

1. ``leaf-parse``       — the proof's ``nodeBytes`` is a ``ChangeLogNodeV2``
                          wrapping a TLS-encoded ``ATLeafData`` of type
                          ``RELEASE``; extract ``dataHash`` and ``expiryMs``.
2. ``proof-shape``      — the proof targets the PCC AT log (logType/nodeType/
                          application values per the Transparency Log appendix).
3. ``merkle-root``      — recompute the Merkle root from ``nodeBytes`` +
                          ``hashesOfPeersInPathToRoot`` + ``nodePosition`` and
                          compare with ``LogHead.logHeadHash`` from the signed
                          log head the device recorded.
4. ``release-digest``   — recompute the ``Release`` digest from the bundle's
                          own AP ticket and cryptex manifests and compare with
                          the leaf's ``dataHash`` (binds the proof to the
                          actual software measurements).
5. ``slh-signature``    — verify the ECDSA-P256/SHA-256 signature over the log
                          head bytes with Apple's published log public key
                          (requires keys fetched live or supplied from a file).
6. ``leaf-expiry``      — the release entry must not have been expired at the
                          time of the request (clients validate expiry;
                          Release Transparency chapter).
7. ``log-continuity``   — online only: the tree the device saw must still be
                          served with a size/revision no smaller than what the
                          device recorded (append-only property).

Honest verdicts, per node:
  * ``verified``       — every executed check passed and nothing material was
                          skipped (checks 1-5 all ran).
  * ``proof-invalid``  — an executed check failed. This is the red-flag case.
  * ``incomplete``     — no check failed, but a material check could not run
                          (offline without pinned keys, unsupported ticket
                          shape, …). Not a pass.
  * ``not-verifiable`` — the report carries no attestation data for this node.
  * ``unsupported``    — attestation data present but not decodable by this
                          tool (likely a newer format).

Sources: PCC Security Guide — Release Transparency, Appendix: Transparency
Log, Appendix: Attestation Bundle Contents
(https://security.apple.com/documentation/private-cloud-compute/).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_der_public_key

from . import _image4, _merkle, _protobuf
from .report_parser import (
    ALGORITHM_ECDSA_SHA256,
    APPLICATION_PCC,
    LOG_TYPE_AT_LOG,
    NODE_TYPE_ATL_NODE,
    AppleIntelligenceReport,
    InclusionProof,
    PCCNode,
    PCCRequest,
)

__all__ = [
    "ATLeafData",
    "Check",
    "CheckStatus",
    "NodeResult",
    "NodeVerdict",
    "ReportResult",
    "RequestResult",
    "TrustedKeys",
    "parse_at_leaf_data",
    "verify_node",
    "verify_report",
]

AT_LEAF_TYPE_RELEASE = 1  # ATLeafType.RELEASE, Transparency Log appendix


class CheckStatus(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


class NodeVerdict(str, Enum):
    VERIFIED = "verified"
    PROOF_INVALID = "proof-invalid"
    INCOMPLETE = "incomplete"
    NOT_VERIFIABLE = "not-verifiable"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class Check:
    name: str
    status: CheckStatus
    detail: str


@dataclass(frozen=True)
class ATLeafData:
    """Parsed ``ATLeafData`` TLS-presentation-language struct."""

    version: int
    leaf_type: int
    description: bytes
    data_hash: bytes
    expiry_ms: int


@dataclass(frozen=True)
class NodeResult:
    node: PCCNode
    verdict: NodeVerdict
    checks: tuple[Check, ...]
    summary: str


@dataclass(frozen=True)
class RequestResult:
    request: PCCRequest
    nodes: tuple[NodeResult, ...]

    @property
    def verdict(self) -> NodeVerdict:
        """Worst-of-nodes rollup; ``not-verifiable`` when no node has data."""
        verdicts = {n.verdict for n in self.nodes}
        for worst in (
            NodeVerdict.PROOF_INVALID,
            NodeVerdict.UNSUPPORTED,
            NodeVerdict.INCOMPLETE,
        ):
            if worst in verdicts:
                return worst
        if NodeVerdict.VERIFIED in verdicts:
            return NodeVerdict.VERIFIED
        return NodeVerdict.NOT_VERIFIABLE


@dataclass(frozen=True)
class ReportResult:
    requests: tuple[RequestResult, ...]
    on_device_count: int
    pcc_model_request_count: int
    parser_warnings: tuple[str, ...]
    online: bool

    def counts(self) -> dict[str, int]:
        result = {v.value: 0 for v in NodeVerdict}
        for request in self.requests:
            result[request.verdict.value] += 1
        return result


class TrustedKeys:
    """Log-head signing keys, addressed by SHA-256 of their DER SPKI.

    ``signingKeySPKIHash`` "is a hash of the DER encoded public key used to
    verify the signature" (Transparency Log appendix). Confirmed against live
    data: SHA-256 of the SPKI served by the researcher API equals the
    ``signingKeySPKIHash`` in real attestation bundles.
    """

    def __init__(self, spkis: list[bytes]) -> None:
        self._by_hash: dict[bytes, bytes] = {hashlib.sha256(spki).digest(): spki for spki in spkis}

    def __len__(self) -> int:
        return len(self._by_hash)

    @property
    def spkis(self) -> list[bytes]:
        return list(self._by_hash.values())

    def lookup(self, spki_hash: bytes) -> bytes | None:
        return self._by_hash.get(spki_hash)


def parse_at_leaf_data(node_bytes: bytes) -> ATLeafData:
    """Parse ``ChangeLogNodeV2 { bytes value = 1 }`` wrapping ``ATLeafData``.

    ATLeafData (TLS 1.3 presentation language, Transparency Log appendix):
    ``SerializationVersion version`` (1 byte), ``ATLeafType type`` (1 byte),
    ``opaque description<0..255>``, ``HashValue dataHash`` (= opaque
    ``<1..255>``), ``uint64 expiryMs``, ``Extension extensions<0..65535>``.
    """
    wrapper = _protobuf.decode(node_bytes)
    value = _protobuf.first_bytes(wrapper, 1)
    if value is None:
        raise ValueError("ChangeLogNodeV2 has no value field")
    i = 0

    def take(n: int) -> bytes:
        nonlocal i
        if i + n > len(value):
            raise ValueError("truncated ATLeafData")
        chunk = value[i : i + n]
        i += n
        return chunk

    version = take(1)[0]
    leaf_type = take(1)[0]
    description = take(take(1)[0])
    data_hash = take(take(1)[0])
    expiry_ms = int.from_bytes(take(8), "big")
    # extensions vector (2-byte length) may follow; ignore contents, but a
    # truncated vector is malformed.
    if i < len(value):
        ext_len = int.from_bytes(take(2), "big")
        take(ext_len)
    if i != len(value):
        raise ValueError("trailing bytes after ATLeafData")
    return ATLeafData(
        version=version,
        leaf_type=leaf_type,
        description=description,
        data_hash=data_hash,
        expiry_ms=expiry_ms,
    )


def _verify_slh_signature(proof: InclusionProof, keys: TrustedKeys) -> Check:
    signature = proof.slh.signature
    if signature.algorithm != ALGORITHM_ECDSA_SHA256:
        return Check(
            "slh-signature",
            CheckStatus.SKIPPED,
            f"signature algorithm {signature.algorithm} is not ECDSA_SHA256 "
            f"({ALGORITHM_ECDSA_SHA256}), the only algorithm this tool can verify; this "
            "could be a legitimate future format this version predates, or a downgrade "
            "attempt — this check could not confirm or rule out either, so the verdict "
            "will not exceed 'incomplete'",
        )
    spki = keys.lookup(signature.signing_key_spki_hash)
    if spki is None:
        return Check(
            "slh-signature",
            CheckStatus.FAILED,
            "no known log public key matches the signingKeySPKIHash recorded by the "
            "device — the log head was not signed by a key Apple currently publishes",
        )
    try:
        public_key = load_der_public_key(spki)
    except (ValueError, TypeError):
        return Check("slh-signature", CheckStatus.SKIPPED, "log public key SPKI unparseable")
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        return Check("slh-signature", CheckStatus.SKIPPED, "log public key is not an EC key")
    try:
        public_key.verify(signature.signature, proof.slh.object_bytes, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return Check(
            "slh-signature",
            CheckStatus.FAILED,
            "the signed log head's ECDSA signature does not verify with Apple's published log key",
        )
    return Check(
        "slh-signature",
        CheckStatus.PASSED,
        "log head signature verifies with Apple's published log key",
    )


def verify_node(
    node: PCCNode,
    request_timestamp: float | None,
    keys: TrustedKeys | None,
    current_log_heads: dict[int, tuple[int, int]] | None = None,
) -> NodeResult:
    """Verify one PCC node entry.

    ``current_log_heads`` maps treeId -> (logSize, revision) fetched live; pass
    ``None`` when offline.
    """
    if not node.has_bundle:
        return NodeResult(
            node=node,
            verdict=NodeVerdict.NOT_VERIFIABLE,
            checks=(),
            summary=(
                "the report contains no attestation data for this node, so there is "
                "nothing to check against the transparency log"
            ),
        )
    if node.bundle is None:
        return NodeResult(
            node=node,
            verdict=NodeVerdict.UNSUPPORTED,
            checks=(),
            summary=(
                f"attestation data is present but could not be decoded "
                f"({node.bundle_error}); it may use a newer format than this tool knows"
            ),
        )

    bundle = node.bundle
    checks: list[Check] = []

    proof = bundle.inclusion_proof
    if proof is None:
        return NodeResult(
            node=node,
            verdict=NodeVerdict.INCOMPLETE,
            checks=(),
            summary="the attestation bundle carries no transparency-log inclusion proof",
        )

    # 1. leaf-parse
    leaf: ATLeafData | None = None
    try:
        leaf = parse_at_leaf_data(proof.node_bytes)
    except (ValueError, _protobuf.DecodeError) as exc:
        checks.append(Check("leaf-parse", CheckStatus.FAILED, f"log leaf unparseable: {exc}"))
    if leaf is not None:
        if leaf.leaf_type != AT_LEAF_TYPE_RELEASE:
            checks.append(
                Check(
                    "leaf-parse",
                    CheckStatus.FAILED,
                    f"log leaf is not a RELEASE entry (type {leaf.leaf_type})",
                )
            )
            # data_hash/expiry_ms are only meaningful for a RELEASE leaf; treat the
            # leaf as unusable so checks 4 and 6 skip instead of comparing garbage.
            leaf = None
        else:
            checks.append(Check("leaf-parse", CheckStatus.PASSED, "log leaf is a RELEASE entry"))

    # 2. proof-shape
    head = proof.slh.log_head
    shape_problems: list[str] = []
    if proof.log_type != LOG_TYPE_AT_LOG:
        shape_problems.append(f"proof logType {proof.log_type} != AT_LOG({LOG_TYPE_AT_LOG})")
    if proof.node_type != NODE_TYPE_ATL_NODE:
        shape_problems.append(f"proof nodeType {proof.node_type} != ATL_NODE({NODE_TYPE_ATL_NODE})")
    if head.application != APPLICATION_PCC:
        shape_problems.append(
            f"log head application {head.application} != PRIVATE_CLOUD_COMPUTE({APPLICATION_PCC})"
        )
    if head.log_type != LOG_TYPE_AT_LOG:
        shape_problems.append(f"log head logType {head.log_type} != AT_LOG({LOG_TYPE_AT_LOG})")
    checks.append(
        Check(
            "proof-shape",
            CheckStatus.FAILED if shape_problems else CheckStatus.PASSED,
            "; ".join(shape_problems) or "proof targets the PCC AT log",
        )
    )

    # 3. merkle-root
    root = _merkle.root_from_inclusion_proof(
        _merkle.leaf_hash(proof.node_bytes),
        proof.node_position,
        head.log_size,
        list(proof.peer_hashes),
    )
    if root is None:
        checks.append(
            Check(
                "merkle-root",
                CheckStatus.FAILED,
                "inclusion proof is malformed (position/path inconsistent with tree size)",
            )
        )
    elif root != head.log_head_hash:
        checks.append(
            Check(
                "merkle-root",
                CheckStatus.FAILED,
                "recomputed Merkle root does not match the signed log head — the proof "
                "does not place this leaf in the log the device trusted",
            )
        )
    else:
        checks.append(
            Check(
                "merkle-root",
                CheckStatus.PASSED,
                f"leaf {proof.node_position} of {head.log_size} hashes to the signed root",
            )
        )

    # 4. release-digest
    if leaf is None:
        checks.append(
            Check(
                "release-digest",
                CheckStatus.SKIPPED,
                "log leaf unparseable or not a RELEASE entry",
            )
        )
    elif not bundle.ap_ticket:
        checks.append(Check("release-digest", CheckStatus.SKIPPED, "bundle carries no AP ticket"))
    else:
        manifests = bundle.cryptex_manifests(_image4.CRYPTEX_SLOT_UUID)
        try:
            digest = _image4.release_digest(bundle.ap_ticket, manifests)
        except _image4.Image4Error as exc:
            checks.append(
                Check(
                    "release-digest",
                    CheckStatus.SKIPPED,
                    f"could not recompute the release digest from this bundle's tickets "
                    f"({exc}); unable to confirm the leaf matches the measurements",
                )
            )
        else:
            if digest == leaf.data_hash:
                checks.append(
                    Check(
                        "release-digest",
                        CheckStatus.PASSED,
                        "software measurements in the bundle reproduce the logged release digest",
                    )
                )
            else:
                checks.append(
                    Check(
                        "release-digest",
                        CheckStatus.FAILED,
                        "release digest recomputed from the bundle's measurements does "
                        "NOT match the logged entry",
                    )
                )

    # 5. slh-signature
    if keys is None or len(keys) == 0:
        checks.append(
            Check(
                "slh-signature",
                CheckStatus.SKIPPED,
                "no log public keys available (offline and no --keys file); the signed "
                "log head was not verified",
            )
        )
    else:
        checks.append(_verify_slh_signature(proof, keys))

    # 6. leaf-expiry
    if leaf is None:
        checks.append(
            Check(
                "leaf-expiry",
                CheckStatus.SKIPPED,
                "log leaf unparseable or not a RELEASE entry",
            )
        )
    elif request_timestamp is None:
        checks.append(Check("leaf-expiry", CheckStatus.SKIPPED, "request has no timestamp"))
    elif request_timestamp * 1000.0 <= leaf.expiry_ms:
        checks.append(
            Check(
                "leaf-expiry",
                CheckStatus.PASSED,
                "the logged release was unexpired at request time",
            )
        )
    else:
        checks.append(
            Check(
                "leaf-expiry",
                CheckStatus.FAILED,
                "the logged release entry was already expired when this request ran — "
                "devices are supposed to reject expired releases",
            )
        )

    # 7. log-continuity (online)
    if current_log_heads is None:
        checks.append(
            Check("log-continuity", CheckStatus.SKIPPED, "offline; live log not consulted")
        )
    elif head.tree_id not in current_log_heads:
        checks.append(
            Check(
                "log-continuity",
                CheckStatus.SKIPPED,
                f"tree {head.tree_id} is not among the trees currently served for PCC "
                "(logs can legitimately roll; see docs)",
            )
        )
    else:
        live_size, live_revision = current_log_heads[head.tree_id]
        if live_size >= head.log_size and live_revision >= head.revision:
            checks.append(
                Check(
                    "log-continuity",
                    CheckStatus.PASSED,
                    f"live log (size {live_size}) has only grown since the device saw "
                    f"size {head.log_size}",
                )
            )
        else:
            checks.append(
                Check(
                    "log-continuity",
                    CheckStatus.FAILED,
                    f"live log (size {live_size}, revision {live_revision}) is smaller "
                    f"than what the device recorded (size {head.log_size}, revision "
                    f"{head.revision}) — an append-only log must never shrink",
                )
            )

    return _summarize_node(node, checks)


_MATERIAL_CHECKS = {
    "leaf-parse",
    "proof-shape",
    "merkle-root",
    "release-digest",
    "slh-signature",
    "leaf-expiry",
}


def _summarize_node(node: PCCNode, checks: list[Check]) -> NodeResult:
    failed = [c for c in checks if c.status is CheckStatus.FAILED]
    if failed:
        return NodeResult(
            node=node,
            verdict=NodeVerdict.PROOF_INVALID,
            checks=tuple(checks),
            summary="; ".join(f"{c.name}: {c.detail}" for c in failed),
        )
    material_skipped = [
        c for c in checks if c.status is CheckStatus.SKIPPED and c.name in _MATERIAL_CHECKS
    ]
    if material_skipped:
        return NodeResult(
            node=node,
            verdict=NodeVerdict.INCOMPLETE,
            checks=tuple(checks),
            summary="; ".join(f"{c.name}: {c.detail}" for c in material_skipped),
        )
    if node.proxied_by is not None:
        # Apple's on-device daemon does not itself fully verify proxied compute-node
        # attestations (it trusts the proxy's transitive relationship) — this check
        # is pcc-verify's own independent verification, not a re-confirmation of
        # something the device already checked. The verdict taxonomy must surface
        # that distinction rather than presenting proxied and direct nodes
        # identically (see docs/FEASIBILITY.md, "Nodes recorded via Trusted Proxy").
        summary = (
            "this proxied node's attestation cryptographically chains to a release in "
            "Apple's public transparency log — verified independently by pcc-verify; "
            "note that Apple's on-device daemon does not itself fully verify proxied "
            "attestations, so this check is not a re-confirmation of an on-device check"
        )
    else:
        summary = (
            "this request's attestation cryptographically chains to a release in "
            "Apple's public transparency log"
        )
    return NodeResult(
        node=node,
        verdict=NodeVerdict.VERIFIED,
        checks=tuple(checks),
        summary=summary,
    )


def verify_report(
    report: AppleIntelligenceReport,
    keys: TrustedKeys | None,
    current_log_heads: dict[int, tuple[int, int]] | None = None,
    online: bool | None = None,
) -> ReportResult:
    """Verify every PCC request in a parsed report.

    ``online`` reports whether this run consulted live Apple infrastructure at
    all. Defaults to ``current_log_heads is not None`` for callers that only
    ever fetch log heads together with keys; a caller that fetches keys and
    log heads as independent, separately-fallible steps (as cli.py does)
    should pass ``online`` explicitly so a partial fetch (e.g. keys obtained
    but log heads unreachable) is never misreported as "offline" — that would
    understate what was actually verified.
    """
    if online is None:
        online = current_log_heads is not None
    request_results = []
    for request in report.pcc_requests:
        node_results = tuple(
            verify_node(node, request.timestamp, keys, current_log_heads) for node in request.nodes
        )
        request_results.append(RequestResult(request=request, nodes=node_results))
    return ReportResult(
        requests=tuple(request_results),
        on_device_count=sum(1 for m in report.model_requests if m.is_on_device),
        pcc_model_request_count=sum(1 for m in report.model_requests if m.is_pcc),
        parser_warnings=report.warnings,
        online=online,
    )
