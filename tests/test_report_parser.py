"""Report-parser tests over synthetic exports in both bundle encodings."""

from __future__ import annotations

import base64
import hashlib

import pytest

from pcc_verify.report_parser import (
    ReportParseError,
    parse_attestation_bundle,
    parse_report,
)

from .conftest import (
    CRYPTEX_SLOT,
    build_ticket,
    json_bundle,
    make_synthetic_log,
    protobuf_bundle,
    report_json,
)


@pytest.fixture
def log():
    return make_synthetic_log([hashlib.sha256(b"release").digest()])


class TestTopLevel:
    def test_full_report(self, synthetic_world) -> None:
        _, report_dict, _ = synthetic_world
        report = parse_report(report_dict)
        assert len(report.model_requests) == 1
        assert report.model_requests[0].is_pcc
        assert len(report.pcc_requests) == 1
        request = report.pcc_requests[0]
        assert request.pipeline_kind == "tie-cloudboard-apple-com"
        assert isinstance(request.pipeline_parameters, dict)
        assert request.nodes[0].bundle is not None
        assert request.nodes[0].bundle.encoding == "json"

    def test_not_a_report(self) -> None:
        with pytest.raises(ReportParseError):
            parse_report({"something": "else"})

    def test_empty_report(self) -> None:
        report = parse_report({"modelRequests": [], "privateCloudComputeRequests": []})
        assert report.model_requests == ()
        assert report.pcc_requests == ()

    def test_on_device_entry(self) -> None:
        report = parse_report(
            report_json(
                [],
                model_requests=[
                    {
                        "timestamp": 1.0,
                        "identifier": "x",
                        "prompt": "p",
                        "response": "r",
                        "model": "m",
                        "modelVersion": "1",
                        "clientIdentifier": "c",
                        "executionEnvironment": "OnDevice",
                    }
                ],
            )
        )
        assert report.model_requests[0].is_on_device

    def test_unknown_fields_tolerated(self, synthetic_world) -> None:
        _, report_dict, _ = synthetic_world
        report_dict["modelRequests"][0]["useCase"] = "future-field"
        report_dict["privateCloudComputeRequests"][0]["futureKey"] = {"x": 1}
        report = parse_report(report_dict)
        assert report.model_requests[0].extra["useCase"] == "future-field"

    def test_empty_bundle_is_flagged_not_fatal(self, log) -> None:
        node = {"node": base64.b64encode(b"\x0b" * 32).decode(), "attestationBundle": ""}
        report = parse_report(report_json([node]))
        parsed = report.pcc_requests[0].nodes[0]
        assert parsed.has_bundle is False
        assert parsed.bundle is None
        assert parsed.bundle_error is None

    def test_undecodable_bundle_warns(self) -> None:
        node = {"attestationBundle": "!!!! not base64 not json !!!!"}
        report = parse_report(report_json([node]))
        parsed = report.pcc_requests[0].nodes[0]
        assert parsed.has_bundle is True
        assert parsed.bundle is None
        assert parsed.bundle_error is not None
        assert report.warnings

    def test_proxied_node(self, log) -> None:
        ap = build_ticket()
        node = {
            "node": base64.b64encode(b"\x0c" * 32).decode(),
            "proxiedBy": base64.b64encode(b"\x0d" * 32).decode(),
            "attestationBundle": json_bundle(log, 5, ap, []),
        }
        parsed = parse_report(report_json([node])).pcc_requests[0].nodes[0]
        assert parsed.proxied_by == b"\x0d" * 32


class TestBundleEncodings:
    def test_json_and_protobuf_agree(self, log) -> None:
        ap = build_ticket()
        cryptexes = [build_ticket(board=b"\x02\x01\x07")]
        from_json = parse_attestation_bundle(json_bundle(log, 5, ap, cryptexes))
        from_pb = parse_attestation_bundle(protobuf_bundle(log, 5, ap, cryptexes))
        assert from_json.encoding == "json"
        assert from_pb.encoding == "protobuf"
        assert from_json.ap_ticket == from_pb.ap_ticket
        assert from_json.cryptex_manifests(CRYPTEX_SLOT) == from_pb.cryptex_manifests(CRYPTEX_SLOT)
        ip_json, ip_pb = from_json.inclusion_proof, from_pb.inclusion_proof
        assert ip_json is not None and ip_pb is not None
        assert ip_json.node_bytes == ip_pb.node_bytes
        assert ip_json.node_position == ip_pb.node_position
        assert ip_json.peer_hashes == ip_pb.peer_hashes
        assert ip_json.slh.object_bytes == ip_pb.slh.object_bytes
        assert ip_json.slh.signature == ip_pb.slh.signature
        assert ip_json.slh.log_head == ip_pb.slh.log_head

    def test_log_head_fields(self, log) -> None:
        bundle = parse_attestation_bundle(json_bundle(log, 5, build_ticket(), []))
        assert bundle.inclusion_proof is not None
        head = bundle.inclusion_proof.slh.log_head
        assert head.log_size == len(log.leaves)
        assert head.tree_id == log.tree_id
        assert head.application == 5
        assert head.log_type == 5

    def test_salt_entries_are_not_manifests(self, log) -> None:
        bundle = parse_attestation_bundle(
            json_bundle(log, 5, build_ticket(), [build_ticket(board=b"\x02\x01\x07")])
        )
        entries = bundle.sealed_hashes[CRYPTEX_SLOT]
        kinds = {e.kind for e in entries}
        assert "cryptexSalt" in kinds
        assert len(bundle.cryptex_manifests(CRYPTEX_SLOT)) == 1
