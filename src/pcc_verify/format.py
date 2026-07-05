"""Human-readable and machine-readable output for verification results.

The wording here is deliberate: a verdict is only ever as strong as the checks
that actually ran, and readers should not need a cryptography background to
understand what was and was not established.
"""

from __future__ import annotations

import base64
import datetime
import json
from typing import Any

from . import __version__
from .verify import CheckStatus, NodeResult, NodeVerdict, ReportResult, RequestResult

__all__ = ["to_json", "to_markdown", "to_terminal"]

_VERDICT_LABELS = {
    NodeVerdict.VERIFIED: "verified",
    NodeVerdict.PROOF_INVALID: "PROOF INVALID",
    NodeVerdict.INCOMPLETE: "incomplete",
    NodeVerdict.NOT_VERIFIABLE: "not verifiable",
    NodeVerdict.UNSUPPORTED: "unsupported format",
}

_VERDICT_EXPLANATIONS = {
    NodeVerdict.VERIFIED: (
        "The attestation data your device recorded for these requests chains, "
        "cryptographically, to a software release published in Apple's transparency log."
    ),
    NodeVerdict.PROOF_INVALID: (
        "A cryptographic check FAILED for these requests. This should not happen for "
        "genuine data and is worth investigating — see the per-request details."
    ),
    NodeVerdict.INCOMPLETE: (
        "No check failed, but some checks could not run (for example: offline, or a "
        "ticket shape this tool cannot canonicalize). Not counted as verified."
    ),
    NodeVerdict.NOT_VERIFIABLE: (
        "The exported report contains no attestation data for these requests, so there "
        "is nothing to check them against. This is common: the report only carries "
        "attestation bundles for some nodes."
    ),
    NodeVerdict.UNSUPPORTED: (
        "Attestation data is present but in a format this tool could not decode — "
        "possibly a newer OS format. Please report an issue."
    ),
}

_STATUS_MARKS = {
    CheckStatus.PASSED: "+",
    CheckStatus.FAILED: "x",
    CheckStatus.SKIPPED: "-",
}


def _timestamp(value: float | None) -> str:
    if value is None:
        return "unknown time"
    return datetime.datetime.fromtimestamp(value, tz=datetime.timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%SZ"
    )


def _node_label(result: NodeResult, index: int) -> str:
    node_id = result.node.node_id
    short = base64.b64encode(node_id).decode()[:12] + "…" if node_id else f"#{index}"
    proxied = " (via trusted proxy)" if result.node.proxied_by else ""
    return f"node {short}{proxied}"


# --------------------------------------------------------------------------


def to_terminal(result: ReportResult, verbose: bool = False) -> str:
    lines: list[str] = []
    counts = result.counts()
    total = len(result.requests)
    lines.append(f"pcc-verify {__version__} — Apple Intelligence Report verification")
    lines.append("")
    mode = "online (live transparency log consulted)" if result.online else "offline"
    lines.append(f"Mode: {mode}")
    lines.append(
        f"Requests routed to Private Cloud Compute: {total}"
        + (
            f"   (plus {result.on_device_count} handled on-device — nothing left the "
            "device for those)"
            if result.on_device_count
            else ""
        )
    )
    lines.append("")
    for verdict in NodeVerdict:
        count = counts[verdict.value]
        if count == 0:
            continue
        lines.append(f"  {count:4d}  {_VERDICT_LABELS[verdict]}")
        lines.append(f"        {_VERDICT_EXPLANATIONS[verdict]}")
    if total == 0:
        lines.append(
            "  The report contains no Private Cloud Compute requests. If you expected "
            "some: the report only records activity while enabled, and the 15-minute "
            "default duration captures very little — set it to 7 days and retry."
        )
    lines.append("")

    for request_result in result.requests:
        show = verbose or request_result.verdict in (
            NodeVerdict.PROOF_INVALID,
            NodeVerdict.UNSUPPORTED,
        )
        if not show:
            continue
        lines.extend(_terminal_request(request_result))
    if result.parser_warnings:
        lines.append("Parser warnings:")
        lines.extend(f"  - {w}" for w in result.parser_warnings)
        lines.append("")
    lines.append(
        "What this cannot prove: the report itself is unsigned, and runtime properties "
        "(request routing, data deletion) leave no trace in it. See the README's "
        '"What a verdict means" section.'
    )
    return "\n".join(lines)


def _terminal_request(request_result: RequestResult) -> list[str]:
    request = request_result.request
    lines = [
        f"request {request.request_id}  [{_timestamp(request.timestamp)}]  "
        f"→ {_VERDICT_LABELS[request_result.verdict]}"
    ]
    for i, node_result in enumerate(request_result.nodes):
        lines.append(f"  {_node_label(node_result, i)}: {_VERDICT_LABELS[node_result.verdict]}")
        for check in node_result.checks:
            lines.append(f"    [{_STATUS_MARKS[check.status]}] {check.name}: {check.detail}")
        if not node_result.checks or node_result.node.proxied_by is not None:
            lines.append(f"    {node_result.summary}")
    lines.append("")
    return lines


# --------------------------------------------------------------------------


def to_json(result: ReportResult) -> dict[str, Any]:
    def node_dict(node_result: NodeResult) -> dict[str, Any]:
        node = node_result.node
        return {
            "node": base64.b64encode(node.node_id).decode() if node.node_id else None,
            "nodeState": node.node_state,
            "proxiedBy": base64.b64encode(node.proxied_by).decode() if node.proxied_by else None,
            "verdict": node_result.verdict.value,
            "summary": node_result.summary,
            "checks": [
                {"name": c.name, "status": c.status.value, "detail": c.detail}
                for c in node_result.checks
            ],
        }

    return {
        "tool": {"name": "pcc-verify", "version": __version__},
        "mode": "online" if result.online else "offline",
        "summary": {
            "pccRequests": len(result.requests),
            "onDeviceModelRequests": result.on_device_count,
            "verdictCounts": result.counts(),
        },
        "requests": [
            {
                "requestId": r.request.request_id,
                "timestamp": r.request.timestamp,
                "pipelineKind": r.request.pipeline_kind,
                "verdict": r.verdict.value,
                "nodes": [node_dict(n) for n in r.nodes],
            }
            for r in result.requests
        ],
        "parserWarnings": list(result.parser_warnings),
    }


# --------------------------------------------------------------------------


def to_markdown(result: ReportResult) -> str:
    counts = result.counts()
    lines = [
        "# Apple Intelligence Report — PCC verification",
        "",
        f"_Generated by pcc-verify {__version__} "
        f"({'online' if result.online else 'offline'} mode)._",
        "",
        "| Verdict | Requests | Meaning |",
        "|---|---:|---|",
    ]
    for verdict in NodeVerdict:
        if counts[verdict.value] == 0:
            continue
        lines.append(
            f"| {_VERDICT_LABELS[verdict]} | {counts[verdict.value]} | "
            f"{_VERDICT_EXPLANATIONS[verdict]} |"
        )
    if result.on_device_count:
        lines.append(
            f"| on-device | {result.on_device_count} | Handled locally; nothing left the "
            "device, so there is nothing to verify against a cloud log. |"
        )
    lines.append("")
    lines.append("## Requests")
    lines.append("")
    for request_result in result.requests:
        request = request_result.request
        lines.append(
            f"### `{request.request_id}` — {_VERDICT_LABELS[request_result.verdict]} "
            f"({_timestamp(request.timestamp)})"
        )
        lines.append("")
        for i, node_result in enumerate(request_result.nodes):
            lines.append(f"- **{_node_label(node_result, i)}**: {node_result.verdict.value}")
            for check in node_result.checks:
                lines.append(f"  - `{check.status.value}` {check.name}: {check.detail}")
            if not node_result.checks or node_result.node.proxied_by is not None:
                lines.append(f"  - {node_result.summary}")
        lines.append("")
    lines.append("---")
    lines.append(
        "_A “verified” verdict means the recorded attestation chains to a release in "
        "Apple's public transparency log. It does not (and cannot) prove runtime "
        "properties, and the report itself is produced, unsigned, by the device._"
    )
    return "\n".join(lines)


def dumps_json(result: ReportResult) -> str:
    return json.dumps(to_json(result), indent=2, sort_keys=False)
