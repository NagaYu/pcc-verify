"""Parser for the exported Apple Intelligence Report (``Apple_Intelligence_Report.json``).

The report format is documented by Apple in the PCC Security Guide,
"Appendix: Apple Intelligence Report":
https://security.apple.com/documentation/private-cloud-compute/appendix_appleintelligencereport

Top level:
  * ``modelRequests`` — every Apple Intelligence request, with
    ``executionEnvironment`` of ``OnDevice`` or ``PrivateCloudCompute``.
  * ``privateCloudComputeRequests`` — one entry per PCC request, each listing
    the PCC ``nodes`` involved; a node's ``attestationBundle`` may be empty.

Attestation bundles appear in two encodings (same appendix, "Release Notes"
page): embedded JSON on OS releases before 26.4, and Base64-encoded Protobuf
from macOS/iOS/iPadOS 26.4 on. Both are handled here. The protobuf field
numbers follow "Appendix: Attestation Bundle Contents":
https://security.apple.com/documentation/private-cloud-compute/appendix_attestationbundle
and the ``LogEntry``/``SignedObject``/``Signature`` messages follow
"Appendix: Transparency Log":
https://security.apple.com/documentation/private-cloud-compute/appendix_transparencylog

Unknown fields are preserved or ignored, never fatal: Apple has already changed
this format once (26.4) and will again.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import _protobuf

__all__ = [
    "AppleIntelligenceReport",
    "AttestationBundle",
    "InclusionProof",
    "LogHead",
    "ModelRequest",
    "PCCNode",
    "PCCRequest",
    "ReportParseError",
    "SealedHashEntry",
    "Signature",
    "SignedLogHead",
    "parse_report",
    "parse_report_file",
]

# Enum values from the Transparency Log appendix: "The value for `Application`
# fields is PRIVATE_CLOUD_COMPUTE = 5"; LogEntry.logType "value is 5 for the
# PCC log" (AT_LOG); LogEntry.nodeType "value is 7 for the PCC log" (ATL_NODE);
# Signature.SignatureAlgorithm.ECDSA_SHA256 = 1.
APPLICATION_PCC = 5
LOG_TYPE_AT_LOG = 5
NODE_TYPE_ATL_NODE = 7
ALGORITHM_ECDSA_SHA256 = 1

_LOG_TYPE_NAMES = {"AT_LOG": LOG_TYPE_AT_LOG}
_NODE_TYPE_NAMES = {"ATL_NODE": NODE_TYPE_ATL_NODE}
_ALGORITHM_NAMES = {"ECDSA_SHA256": ALGORITHM_ECDSA_SHA256}


class ReportParseError(ValueError):
    """Raised when the report file itself cannot be understood."""


@dataclass(frozen=True)
class ModelRequest:
    """One entry of ``modelRequests``."""

    timestamp: float | None
    identifier: str
    prompt: str
    response: str
    model: str
    model_version: str
    client_identifier: str
    execution_environment: str
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def is_on_device(self) -> bool:
        return self.execution_environment == "OnDevice"

    @property
    def is_pcc(self) -> bool:
        return self.execution_environment == "PrivateCloudCompute"


@dataclass(frozen=True)
class Signature:
    signature: bytes
    signing_key_spki_hash: bytes
    algorithm: int  # ALGORITHM_ECDSA_SHA256, or raw value for future algorithms


@dataclass(frozen=True)
class LogHead:
    """Parsed ``LogHead`` protobuf (Transparency Log appendix field numbers)."""

    log_beginning_ms: int
    log_size: int
    log_head_hash: bytes
    revision: int
    log_type: int
    application: int
    tree_id: int
    timestamp_ms: int


@dataclass(frozen=True)
class SignedLogHead:
    object_bytes: bytes  # the exact signed bytes; parse as LogHead
    signature: Signature
    log_head: LogHead


@dataclass(frozen=True)
class InclusionProof:
    log_type: int
    slh: SignedLogHead
    peer_hashes: tuple[bytes, ...]  # ordered leaf-level first
    node_bytes: bytes
    node_position: int
    node_type: int


@dataclass(frozen=True)
class SealedHashEntry:
    flags: int
    digest: bytes
    image4_manifest: bytes | None  # set for cryptex entries
    kind: str  # "cryptex" | "cryptexSalt" | "secureConfig" | "unknown"


@dataclass(frozen=True)
class AttestationBundle:
    encoding: str  # "json" | "protobuf"
    sep_attestation: bytes
    ap_ticket: bytes
    # slot UUID -> entries, from the SealedHashLedger
    sealed_hashes: dict[str, tuple[SealedHashEntry, ...]]
    provisioning_certificate_chain: tuple[bytes, ...]
    app_data: bytes
    inclusion_proof: InclusionProof | None

    def cryptex_manifests(self, slot_uuid: str) -> list[bytes]:
        """Cryptex Image4 manifests recorded in one sealed-hash slot."""
        return [
            e.image4_manifest
            for e in self.sealed_hashes.get(slot_uuid.upper(), ())
            if e.image4_manifest is not None
        ]


@dataclass(frozen=True)
class PCCNode:
    node_id: bytes | None  # 32-byte node identifier
    node_state: str | None
    proxied_by: bytes | None
    request_execution_log_finalized: bool | None
    has_bundle: bool
    bundle: AttestationBundle | None
    bundle_error: str | None  # set when a non-empty bundle could not be decoded


@dataclass(frozen=True)
class PCCRequest:
    timestamp: float | None
    request_id: str
    pipeline_kind: str
    pipeline_parameters: dict[str, Any] | str | None
    nodes: tuple[PCCNode, ...]


@dataclass(frozen=True)
class AppleIntelligenceReport:
    model_requests: tuple[ModelRequest, ...]
    pcc_requests: tuple[PCCRequest, ...]
    warnings: tuple[str, ...]


# --------------------------------------------------------------------------
# base64 / primitive helpers
# --------------------------------------------------------------------------


def _b64(value: Any, what: str) -> bytes:
    if not isinstance(value, str):
        raise ReportParseError(f"{what}: expected base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ReportParseError(f"{what}: invalid base64") from exc


def _opt_b64(mapping: dict[str, Any], key: str) -> bytes | None:
    value = mapping.get(key)
    if value in (None, ""):
        return None
    return _b64(value, key)


def _as_int(value: Any, what: str) -> int:
    """uint64 values appear as JSON strings in the report (protobuf JSON rules)."""
    if isinstance(value, bool) or value is None:
        raise ReportParseError(f"{what}: expected integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 10)
        except ValueError as exc:
            raise ReportParseError(f"{what}: not an integer") from exc
    raise ReportParseError(f"{what}: expected integer")


def _as_uint(value: Any, what: str) -> int:
    """Like :func:`_as_int`, but for fields that are semantically unsigned
    (e.g. a Merkle leaf index) — rejects a negative value instead of letting
    it flow into index/tree-size arithmetic that only checks upper bounds."""
    result = _as_int(value, what)
    if result < 0:
        raise ReportParseError(f"{what}: must not be negative, got {result}")
    return result


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def _enum_value(value: Any, names: dict[str, int], what: str) -> int:
    if isinstance(value, str):
        if value in names:
            return names[value]
        raise ReportParseError(f"{what}: unknown enum value {value!r}")
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    raise ReportParseError(f"{what}: expected enum")


# --------------------------------------------------------------------------
# JSON-encoded attestation bundle (OS releases before 26.4)
# --------------------------------------------------------------------------


def _parse_log_head(object_bytes: bytes) -> LogHead:
    fields = _protobuf.decode(object_bytes)
    return LogHead(
        log_beginning_ms=_protobuf.first_varint(fields, 1),
        log_size=_protobuf.first_varint(fields, 2),
        log_head_hash=_protobuf.first_bytes(fields, 3) or b"",
        revision=_protobuf.first_varint(fields, 4),
        log_type=_protobuf.first_varint(fields, 5),
        application=_protobuf.first_varint(fields, 6),
        tree_id=_protobuf.first_varint(fields, 7),
        timestamp_ms=_protobuf.first_varint(fields, 8),
    )


def _parse_json_signature(data: dict[str, Any]) -> Signature:
    return Signature(
        signature=_b64(data.get("signature"), "slh.signature.signature"),
        signing_key_spki_hash=_b64(
            data.get("signingKeySPKIHash"), "slh.signature.signingKeySPKIHash"
        ),
        algorithm=_enum_value(data.get("algorithm"), _ALGORITHM_NAMES, "signature.algorithm"),
    )


def _parse_json_inclusion_proof(data: dict[str, Any]) -> InclusionProof:
    slh_data = data.get("slh")
    if not isinstance(slh_data, dict):
        raise ReportParseError("inclusionProof.slh missing")
    object_bytes = _b64(slh_data.get("object"), "slh.object")
    signature_data = slh_data.get("signature")
    if not isinstance(signature_data, dict):
        raise ReportParseError("slh.signature missing")
    peers = data.get("hashesOfPeersInPathToRoot")
    if not isinstance(peers, list):
        raise ReportParseError("hashesOfPeersInPathToRoot missing")
    return InclusionProof(
        log_type=_enum_value(data.get("logType"), _LOG_TYPE_NAMES, "inclusionProof.logType"),
        slh=SignedLogHead(
            object_bytes=object_bytes,
            signature=_parse_json_signature(signature_data),
            log_head=_parse_log_head(object_bytes),
        ),
        peer_hashes=tuple(_b64(p, "peer hash") for p in peers),
        node_bytes=_b64(data.get("nodeBytes"), "inclusionProof.nodeBytes"),
        node_position=_as_uint(data.get("nodePosition"), "inclusionProof.nodePosition"),
        node_type=_enum_value(data.get("nodeType"), _NODE_TYPE_NAMES, "inclusionProof.nodeType"),
    )


def _parse_json_sealed_hashes(data: dict[str, Any]) -> dict[str, tuple[SealedHashEntry, ...]]:
    # JSON shape mirrors the protobuf: {"slots": {uuid: {"hashAlg":…, "entries":[…]}}}
    slots = data.get("slots", data)
    if not isinstance(slots, dict):
        return {}
    result: dict[str, tuple[SealedHashEntry, ...]] = {}
    for slot_uuid, slot in slots.items():
        if not isinstance(slot, dict):
            continue
        entries: list[SealedHashEntry] = []
        for entry in slot.get("entries", []):
            if not isinstance(entry, dict):
                continue
            cryptex = entry.get("cryptex")
            manifest = None
            if isinstance(cryptex, dict):
                manifest = _opt_b64(cryptex, "image4Manifest")
                kind = "cryptex"
            elif "cryptexSalt" in entry:
                kind = "cryptexSalt"
            elif "secureConfig" in entry:
                kind = "secureConfig"
            else:
                kind = "unknown"
            entries.append(
                SealedHashEntry(
                    flags=int(entry.get("flags", 0) or 0),
                    digest=_opt_b64(entry, "digest") or b"",
                    image4_manifest=manifest,
                    kind=kind,
                )
            )
        result[str(slot_uuid).upper()] = tuple(entries)
    return result


def _parse_json_bundle(data: dict[str, Any]) -> AttestationBundle:
    proofs = data.get("transparencyProofs")
    inclusion: InclusionProof | None = None
    if isinstance(proofs, dict):
        inner = proofs.get("proofs")
        if isinstance(inner, dict) and isinstance(inner.get("inclusionProof"), dict):
            inclusion = _parse_json_inclusion_proof(inner["inclusionProof"])
    sealed = data.get("sealedHashes")
    chain = data.get("provisioningCertificateChain")
    return AttestationBundle(
        encoding="json",
        sep_attestation=_opt_b64(data, "sepAttestation") or b"",
        ap_ticket=_opt_b64(data, "apTicket") or b"",
        sealed_hashes=_parse_json_sealed_hashes(sealed) if isinstance(sealed, dict) else {},
        provisioning_certificate_chain=tuple(_b64(c, "provisioningCertificateChain") for c in chain)
        if isinstance(chain, list)
        else (),
        app_data=_opt_b64(data, "appData") or b"",
        inclusion_proof=inclusion,
    )


# --------------------------------------------------------------------------
# Protobuf-encoded attestation bundle (macOS/iOS/iPadOS 26.4 and later)
# --------------------------------------------------------------------------


def _parse_pb_signature(buf: bytes) -> Signature:
    fields = _protobuf.decode(buf)
    return Signature(
        signature=_protobuf.first_bytes(fields, 1) or b"",
        signing_key_spki_hash=_protobuf.first_bytes(fields, 2) or b"",
        algorithm=_protobuf.first_varint(fields, 3),
    )


def _parse_pb_signed_object(buf: bytes) -> SignedLogHead:
    fields = _protobuf.decode(buf)
    object_bytes = _protobuf.first_bytes(fields, 1) or b""
    signature_bytes = _protobuf.first_bytes(fields, 2) or b""
    return SignedLogHead(
        object_bytes=object_bytes,
        signature=_parse_pb_signature(signature_bytes),
        log_head=_parse_log_head(object_bytes),
    )


def _parse_pb_inclusion_proof(buf: bytes) -> InclusionProof:
    # LogEntry message, Transparency Log appendix: logType=1, slh=2,
    # hashesOfPeersInPathToRoot=3, nodeBytes=4, nodePosition=5, nodeType=6.
    fields = _protobuf.decode(buf)
    slh_bytes = _protobuf.first_bytes(fields, 2)
    if slh_bytes is None:
        raise ReportParseError("LogEntry.slh missing")
    return InclusionProof(
        log_type=_protobuf.first_varint(fields, 1),
        slh=_parse_pb_signed_object(slh_bytes),
        peer_hashes=tuple(_protobuf.repeated_bytes(fields, 3)),
        node_bytes=_protobuf.first_bytes(fields, 4) or b"",
        node_position=_protobuf.first_varint(fields, 5),
        node_type=_protobuf.first_varint(fields, 6),
    )


def _parse_pb_sealed_hashes(buf: bytes) -> dict[str, tuple[SealedHashEntry, ...]]:
    # SealedHashLedger { map<string, SealedHash> slots = 1 }; a protobuf map
    # entry is a nested message {1: key, 2: value}.
    ledger = _protobuf.decode(buf)
    result: dict[str, tuple[SealedHashEntry, ...]] = {}
    for map_entry in _protobuf.repeated_bytes(ledger, 1):
        entry_fields = _protobuf.decode(map_entry)
        key = (_protobuf.first_bytes(entry_fields, 1) or b"").decode("utf-8", "replace")
        value = _protobuf.first_bytes(entry_fields, 2) or b""
        sealed = _protobuf.decode(value)
        entries: list[SealedHashEntry] = []
        # SealedHash { hash_alg=1, entries=2 }; Entry { flags=1, digest=2,
        # oneof info { cryptex=3, cryptex_salt=4, secure_config=5 } }
        for entry_buf in _protobuf.repeated_bytes(sealed, 2):
            fields = _protobuf.decode(entry_buf)
            manifest: bytes | None = None
            kind = "unknown"
            cryptex_buf = _protobuf.first_bytes(fields, 3)
            if cryptex_buf is not None:
                kind = "cryptex"
                manifest = _protobuf.first_bytes(_protobuf.decode(cryptex_buf), 1)
            elif fields.get(4) is not None:
                kind = "cryptexSalt"
            elif fields.get(5) is not None:
                kind = "secureConfig"
            entries.append(
                SealedHashEntry(
                    flags=_protobuf.first_varint(fields, 1),
                    digest=_protobuf.first_bytes(fields, 2) or b"",
                    image4_manifest=manifest,
                    kind=kind,
                )
            )
        result[key.upper()] = tuple(entries)
    return result


def _parse_pb_bundle(buf: bytes) -> AttestationBundle:
    # AttestationBundle field numbers, Attestation Bundle appendix:
    # sep_attestation=1, ap_ticket=2, sealed_hashes=3,
    # provisioning_certificate_chain=4, app_data=5, key_expiration=6,
    # transparency_proofs=8.
    fields = _protobuf.decode(buf)
    inclusion: InclusionProof | None = None
    proofs_buf = _protobuf.first_bytes(fields, 8)
    if proofs_buf is not None:
        # TransparencyProofs { ATLogProofs proofs = 1 };
        # ATLogProofs { LogEntry inclusionProof = 1; … }
        proofs = _protobuf.decode(proofs_buf)
        at_log_proofs_buf = _protobuf.first_bytes(proofs, 1)
        if at_log_proofs_buf is not None:
            at_log_proofs = _protobuf.decode(at_log_proofs_buf)
            inclusion_buf = _protobuf.first_bytes(at_log_proofs, 1)
            if inclusion_buf is not None:
                inclusion = _parse_pb_inclusion_proof(inclusion_buf)
    sealed_buf = _protobuf.first_bytes(fields, 3)
    return AttestationBundle(
        encoding="protobuf",
        sep_attestation=_protobuf.first_bytes(fields, 1) or b"",
        ap_ticket=_protobuf.first_bytes(fields, 2) or b"",
        sealed_hashes=_parse_pb_sealed_hashes(sealed_buf) if sealed_buf is not None else {},
        provisioning_certificate_chain=tuple(_protobuf.repeated_bytes(fields, 4)),
        app_data=_protobuf.first_bytes(fields, 5) or b"",
        inclusion_proof=inclusion,
    )


def parse_attestation_bundle(raw: str) -> AttestationBundle:
    """Decode an ``attestationBundle`` string in either report encoding.

    Tries embedded JSON first (pre-26.4 reports), then Base64 protobuf
    (26.4 and later) — the same order Apple's own report tooling uses.
    """
    text = raw.strip()
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ReportParseError(f"bundle looks like JSON but does not parse: {exc}") from exc
        if not isinstance(data, dict):
            raise ReportParseError("JSON bundle is not an object")
        return _parse_json_bundle(data)
    try:
        blob = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ReportParseError("bundle is neither JSON nor valid base64") from exc
    try:
        return _parse_pb_bundle(blob)
    except _protobuf.DecodeError as exc:
        raise ReportParseError(f"bundle protobuf does not parse: {exc}") from exc


# --------------------------------------------------------------------------
# Report top level
# --------------------------------------------------------------------------

_MODEL_REQUEST_KEYS = {
    "timestamp",
    "identifier",
    "prompt",
    "response",
    "model",
    "modelVersion",
    "clientIdentifier",
    "executionEnvironment",
}


def _parse_model_request(data: dict[str, Any]) -> ModelRequest:
    return ModelRequest(
        timestamp=_as_float(data.get("timestamp")),
        identifier=str(data.get("identifier", "")),
        prompt=str(data.get("prompt", "")),
        response=str(data.get("response", "")),
        model=str(data.get("model", "")),
        model_version=str(data.get("modelVersion", "")),
        client_identifier=str(data.get("clientIdentifier", "")),
        execution_environment=str(data.get("executionEnvironment", "")),
        extra={k: v for k, v in data.items() if k not in _MODEL_REQUEST_KEYS},
    )


def _parse_pcc_node(data: dict[str, Any], warnings: list[str], where: str) -> PCCNode:
    raw_bundle = data.get("attestationBundle")
    bundle: AttestationBundle | None = None
    bundle_error: str | None = None
    has_bundle = False
    if isinstance(raw_bundle, str) and raw_bundle != "":
        has_bundle = True
        try:
            bundle = parse_attestation_bundle(raw_bundle)
        except ReportParseError as exc:
            bundle_error = str(exc)
            warnings.append(f"{where}: attestation bundle could not be decoded: {exc}")
    finalized = data.get("requestExecutionLogFinalized")
    return PCCNode(
        node_id=_opt_b64(data, "node"),
        node_state=data.get("nodeState") if isinstance(data.get("nodeState"), str) else None,
        proxied_by=_opt_b64(data, "proxiedBy"),
        request_execution_log_finalized=finalized if isinstance(finalized, bool) else None,
        has_bundle=has_bundle,
        bundle=bundle,
        bundle_error=bundle_error,
    )


def _parse_pcc_request(data: dict[str, Any], warnings: list[str], index: int) -> PCCRequest:
    request_id = str(data.get("requestId", f"#{index}"))
    params_raw = data.get("pipelineParameters")
    params: dict[str, Any] | str | None
    if isinstance(params_raw, str):
        try:
            parsed = json.loads(params_raw)
            params = parsed if isinstance(parsed, dict) else params_raw
        except json.JSONDecodeError:
            params = params_raw
    elif isinstance(params_raw, dict):
        params = params_raw
    else:
        params = None
    nodes_raw = data.get("nodes")
    nodes: list[PCCNode] = []
    if isinstance(nodes_raw, list):
        for i, node in enumerate(nodes_raw):
            if isinstance(node, dict):
                nodes.append(_parse_pcc_node(node, warnings, f"request {request_id} node {i}"))
    return PCCRequest(
        timestamp=_as_float(data.get("timestamp")),
        request_id=request_id,
        pipeline_kind=str(data.get("pipelineKind", "")),
        pipeline_parameters=params,
        nodes=tuple(nodes),
    )


def parse_report(data: dict[str, Any]) -> AppleIntelligenceReport:
    """Parse an already-loaded report JSON object."""
    if not isinstance(data, dict):
        raise ReportParseError("report is not a JSON object")
    model_raw = data.get("modelRequests")
    pcc_raw = data.get("privateCloudComputeRequests")
    if model_raw is None and pcc_raw is None:
        raise ReportParseError(
            "no modelRequests or privateCloudComputeRequests keys — "
            "is this an Apple Intelligence Report export?"
        )
    warnings: list[str] = []
    model_requests = [_parse_model_request(m) for m in (model_raw or []) if isinstance(m, dict)]
    pcc_requests = [
        _parse_pcc_request(r, warnings, i)
        for i, r in enumerate(pcc_raw or [])
        if isinstance(r, dict)
    ]
    return AppleIntelligenceReport(
        model_requests=tuple(model_requests),
        pcc_requests=tuple(pcc_requests),
        warnings=tuple(warnings),
    )


def parse_report_file(path: str | Path) -> AppleIntelligenceReport:
    """Load and parse an exported report file."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ReportParseError(f"cannot read {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ReportParseError(f"{path} is not valid JSON: {exc}") from exc
    return parse_report(data)
