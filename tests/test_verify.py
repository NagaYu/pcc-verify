"""Verification-core tests: every verdict category, honest behavior under tampering."""

from __future__ import annotations

import base64
import hashlib

from pcc_verify import _merkle
from pcc_verify.report_parser import parse_report
from pcc_verify.verify import (
    CheckStatus,
    NodeVerdict,
    TrustedKeys,
    parse_at_leaf_data,
    verify_report,
)

from .conftest import (
    at_leaf_node_bytes,
    build_ticket,
    inclusion_path,
    json_bundle,
    make_synthetic_log,
    mth,
    report_json,
)


def _run(report_dict, keys=None, heads=None):
    return verify_report(parse_report(report_dict), keys, heads)


class TestMerkleAgainstIndependentTree:
    def test_all_positions_verify(self) -> None:
        leaves = [at_leaf_node_bytes(hashlib.sha256(bytes([i])).digest(), 1) for i in range(9)]
        root = mth(leaves)
        for index, leaf in enumerate(leaves):
            recomputed = _merkle.root_from_inclusion_proof(
                _merkle.leaf_hash(leaf), index, len(leaves), inclusion_path(index, leaves)
            )
            assert recomputed == root, f"position {index}"

    def test_wrong_index_fails(self) -> None:
        leaves = [at_leaf_node_bytes(hashlib.sha256(bytes([i])).digest(), 1) for i in range(9)]
        recomputed = _merkle.root_from_inclusion_proof(
            _merkle.leaf_hash(leaves[3]), 4, len(leaves), inclusion_path(3, leaves)
        )
        assert recomputed != mth(leaves)

    def test_out_of_range_returns_none(self) -> None:
        assert _merkle.root_from_inclusion_proof(b"\x00" * 32, 5, 5, []) is None


class TestLeafParse:
    def test_fields(self) -> None:
        digest = hashlib.sha256(b"x").digest()
        leaf = parse_at_leaf_data(at_leaf_node_bytes(digest, 123456, leaf_type=1))
        assert leaf.version == 1
        assert leaf.leaf_type == 1
        assert leaf.data_hash == digest
        assert leaf.expiry_ms == 123456


class TestVerdicts:
    def test_verified_end_to_end(self, synthetic_world) -> None:
        log, report_dict, _ = synthetic_world
        result = _run(report_dict, TrustedKeys([log.spki]), {log.tree_id: (len(log.leaves), 7)})
        assert result.requests[0].verdict is NodeVerdict.VERIFIED
        node = result.requests[0].nodes[0]
        assert {c.status for c in node.checks} == {CheckStatus.PASSED}

    def test_offline_without_keys_is_incomplete_not_verified(self, synthetic_world) -> None:
        _, report_dict, _ = synthetic_world
        result = _run(report_dict, keys=None, heads=None)
        assert result.requests[0].verdict is NodeVerdict.INCOMPLETE

    def test_offline_with_pinned_keys_verifies(self, synthetic_world) -> None:
        log, report_dict, _ = synthetic_world
        result = _run(report_dict, TrustedKeys([log.spki]), heads=None)
        # log-continuity is skipped offline but is not a material check
        assert result.requests[0].verdict is NodeVerdict.VERIFIED

    def test_empty_bundle_not_verifiable(self) -> None:
        node = {"node": base64.b64encode(b"\x0e" * 32).decode(), "attestationBundle": ""}
        result = _run(report_json([node]))
        assert result.requests[0].verdict is NodeVerdict.NOT_VERIFIABLE

    def test_undecodable_bundle_unsupported(self) -> None:
        node = {"attestationBundle": "@@@not-a-bundle@@@"}
        result = _run(report_json([node]))
        assert result.requests[0].verdict is NodeVerdict.UNSUPPORTED

    def test_tampered_leaf_fails_merkle(self, synthetic_world) -> None:
        log, report_dict, _digest = synthetic_world
        # swap the proof's leaf bytes for a different (valid-looking) leaf
        bundle = report_dict["privateCloudComputeRequests"][0]["nodes"][0]["attestationBundle"]
        import json as jsonlib

        data = jsonlib.loads(bundle)
        evil = at_leaf_node_bytes(hashlib.sha256(b"evil").digest(), 1_900_000_000_000)
        data["transparencyProofs"]["proofs"]["inclusionProof"]["nodeBytes"] = base64.b64encode(
            evil
        ).decode()
        report_dict["privateCloudComputeRequests"][0]["nodes"][0]["attestationBundle"] = (
            jsonlib.dumps(data)
        )
        result = _run(report_dict, TrustedKeys([log.spki]))
        node = result.requests[0].nodes[0]
        assert node.verdict is NodeVerdict.PROOF_INVALID
        assert any(c.name == "merkle-root" and c.status is CheckStatus.FAILED for c in node.checks)

    def test_wrong_release_digest_fails(self) -> None:
        # log commits to a digest that does NOT match the bundle's measurements
        wrong = hashlib.sha256(b"some other software").digest()
        log = make_synthetic_log([wrong])
        node = {
            "node": base64.b64encode(b"\x0f" * 32).decode(),
            "attestationBundle": json_bundle(
                log, len(log.leaves) - 1, build_ticket(), [build_ticket(board=b"\x02\x01\x07")]
            ),
        }
        result = _run(report_json([node]), TrustedKeys([log.spki]))
        node_result = result.requests[0].nodes[0]
        assert node_result.verdict is NodeVerdict.PROOF_INVALID
        assert any(
            c.name == "release-digest" and c.status is CheckStatus.FAILED
            for c in node_result.checks
        )

    def test_signature_from_unknown_key_fails(self, synthetic_world) -> None:
        _log, report_dict, _ = synthetic_world
        other = make_synthetic_log([hashlib.sha256(b"other").digest()])
        result = _run(report_dict, TrustedKeys([other.spki]))
        node = result.requests[0].nodes[0]
        assert node.verdict is NodeVerdict.PROOF_INVALID
        assert any(
            c.name == "slh-signature" and c.status is CheckStatus.FAILED for c in node.checks
        )

    def test_expired_release_fails(self) -> None:
        digest_source = build_ticket()
        from .conftest import canonical_ticket_expected, release_der

        digest = hashlib.sha256(release_der(canonical_ticket_expected(), [])).digest()
        log = make_synthetic_log([digest])
        # leaf expiry in make_synthetic_log is 1_900_000_000_000 ms; request after that
        node = {"attestationBundle": json_bundle(log, len(log.leaves) - 1, digest_source, [])}
        report = report_json([node], request_timestamp=2_000_000_000.0)
        result = _run(report, TrustedKeys([log.spki]))
        node_result = result.requests[0].nodes[0]
        assert node_result.verdict is NodeVerdict.PROOF_INVALID
        assert any(
            c.name == "leaf-expiry" and c.status is CheckStatus.FAILED for c in node_result.checks
        )

    def test_shrunken_live_log_fails_continuity(self, synthetic_world) -> None:
        log, report_dict, _ = synthetic_world
        result = _run(report_dict, TrustedKeys([log.spki]), {log.tree_id: (len(log.leaves) - 2, 1)})
        node = result.requests[0].nodes[0]
        assert node.verdict is NodeVerdict.PROOF_INVALID
        assert any(
            c.name == "log-continuity" and c.status is CheckStatus.FAILED for c in node.checks
        )

    def test_unknown_tree_online_is_skipped_not_failed(self, synthetic_world) -> None:
        log, report_dict, _ = synthetic_world
        result = _run(report_dict, TrustedKeys([log.spki]), {999999: (10, 1)})
        node = result.requests[0].nodes[0]
        assert node.verdict is NodeVerdict.VERIFIED
        assert any(
            c.name == "log-continuity" and c.status is CheckStatus.SKIPPED for c in node.checks
        )

    def test_report_counts(self, synthetic_world) -> None:
        log, report_dict, _ = synthetic_world
        result = _run(report_dict, TrustedKeys([log.spki]))
        counts = result.counts()
        assert counts["verified"] == 1
        assert result.pcc_model_request_count == 1
        assert result.on_device_count == 0

    def test_missing_timestamp_cannot_reach_verified(self, synthetic_world) -> None:
        # Regression: leaf-expiry must be material — a node whose release
        # actually expired must never slip through as VERIFIED just because
        # the request carries no timestamp to check expiry against.
        log, report_dict, _ = synthetic_world
        report_dict["privateCloudComputeRequests"][0]["timestamp"] = None
        result = _run(report_dict, TrustedKeys([log.spki]))
        node = result.requests[0].nodes[0]
        assert node.verdict is NodeVerdict.INCOMPLETE
        assert any(c.name == "leaf-expiry" and c.status is CheckStatus.SKIPPED for c in node.checks)

    def test_non_release_leaf_type_does_not_poison_downstream_checks(self, synthetic_world) -> None:
        # Regression: a non-RELEASE leaf must not have its data_hash/expiry_ms
        # consumed by release-digest/leaf-expiry as if they were meaningful.
        import json as jsonlib

        log, report_dict, _ = synthetic_world
        bundle_str = report_dict["privateCloudComputeRequests"][0]["nodes"][0]["attestationBundle"]
        data = jsonlib.loads(bundle_str)
        wrong_type_leaf = at_leaf_node_bytes(
            hashlib.sha256(b"not a release").digest(), 1, leaf_type=3
        )
        data["transparencyProofs"]["proofs"]["inclusionProof"]["nodeBytes"] = base64.b64encode(
            wrong_type_leaf
        ).decode()
        report_dict["privateCloudComputeRequests"][0]["nodes"][0]["attestationBundle"] = (
            jsonlib.dumps(data)
        )
        result = _run(report_dict, TrustedKeys([log.spki]))
        node = result.requests[0].nodes[0]
        assert node.verdict is NodeVerdict.PROOF_INVALID
        release_digest_check = next(c for c in node.checks if c.name == "release-digest")
        leaf_expiry_check = next(c for c in node.checks if c.name == "leaf-expiry")
        assert release_digest_check.status is CheckStatus.SKIPPED
        assert leaf_expiry_check.status is CheckStatus.SKIPPED

    def test_proxied_verified_node_summary_notes_trust_boundary(self, synthetic_world) -> None:
        log, report_dict, _ = synthetic_world
        report_dict["privateCloudComputeRequests"][0]["nodes"][0]["proxiedBy"] = base64.b64encode(
            b"\x0a" * 32
        ).decode()
        result = _run(report_dict, TrustedKeys([log.spki]))
        node = result.requests[0].nodes[0]
        assert node.verdict is NodeVerdict.VERIFIED
        assert "does not itself fully verify proxied attestations" in node.summary

    def test_unknown_signature_algorithm_stays_incomplete(self, synthetic_world) -> None:
        import json as jsonlib

        log, report_dict, _ = synthetic_world
        bundle_str = report_dict["privateCloudComputeRequests"][0]["nodes"][0]["attestationBundle"]
        data = jsonlib.loads(bundle_str)
        data["transparencyProofs"]["proofs"]["inclusionProof"]["slh"]["signature"]["algorithm"] = 99
        report_dict["privateCloudComputeRequests"][0]["nodes"][0]["attestationBundle"] = (
            jsonlib.dumps(data)
        )
        result = _run(report_dict, TrustedKeys([log.spki]))
        node = result.requests[0].nodes[0]
        assert node.verdict is NodeVerdict.INCOMPLETE
        sig_check = next(c for c in node.checks if c.name == "slh-signature")
        assert sig_check.status is CheckStatus.SKIPPED
        assert "downgrade" in sig_check.detail


class TestMerkleNegativeIndex:
    def test_negative_index_rejected(self) -> None:
        leaves = [at_leaf_node_bytes(hashlib.sha256(bytes([i])).digest(), 1) for i in range(9)]
        assert (
            _merkle.root_from_inclusion_proof(
                _merkle.leaf_hash(leaves[0]), -1, len(leaves), inclusion_path(0, leaves)
            )
            is None
        )

    def test_negative_node_position_rejected_at_parse_time(self, synthetic_world) -> None:
        import json as jsonlib

        from pcc_verify.report_parser import ReportParseError, parse_attestation_bundle

        _log, report_dict, _digest = synthetic_world
        bundle_str = report_dict["privateCloudComputeRequests"][0]["nodes"][0]["attestationBundle"]
        data = jsonlib.loads(bundle_str)
        data["transparencyProofs"]["proofs"]["inclusionProof"]["nodePosition"] = "-1"
        try:
            parse_attestation_bundle(jsonlib.dumps(data))
        except ReportParseError as exc:
            assert "must not be negative" in str(exc)
        else:
            raise AssertionError("expected ReportParseError for negative nodePosition")
