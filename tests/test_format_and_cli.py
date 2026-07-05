"""Output-format and CLI smoke tests (no network)."""

from __future__ import annotations

import json

from pcc_verify import cli
from pcc_verify import format as output_format
from pcc_verify.report_parser import parse_report
from pcc_verify.verify import TrustedKeys, verify_report


def _result(synthetic_world, with_keys: bool = True):
    log, report_dict, _ = synthetic_world
    keys = TrustedKeys([log.spki]) if with_keys else None
    return verify_report(parse_report(report_dict), keys)


class TestFormat:
    def test_terminal_mentions_verdict_and_limits(self, synthetic_world) -> None:
        text = output_format.to_terminal(_result(synthetic_world), verbose=True)
        assert "verified" in text
        assert "cannot prove" in text  # honesty footer
        assert "merkle-root" in text  # verbose detail

    def test_terminal_incomplete_wording(self, synthetic_world) -> None:
        text = output_format.to_terminal(_result(synthetic_world, with_keys=False))
        assert "incomplete" in text
        assert "Not counted as verified" in text

    def test_json_structure(self, synthetic_world) -> None:
        data = output_format.to_json(_result(synthetic_world))
        assert data["summary"]["verdictCounts"]["verified"] == 1
        request = data["requests"][0]
        assert request["verdict"] == "verified"
        assert request["nodes"][0]["checks"]
        json.dumps(data)  # must be serializable

    def test_markdown(self, synthetic_world) -> None:
        text = output_format.to_markdown(_result(synthetic_world))
        assert text.startswith("# Apple Intelligence Report")
        assert "verified" in text


class TestCli:
    def test_offline_run_exit_zero(self, synthetic_world, tmp_path, capsys) -> None:
        _, report_dict, _ = synthetic_world
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report_dict))
        json_out = tmp_path / "out.json"
        code = cli.main([str(report_path), "--offline", "--json", str(json_out)])
        assert code == 0
        assert "incomplete" in capsys.readouterr().out
        assert json.loads(json_out.read_text())["mode"] == "offline"

    def test_offline_with_pinned_keys_verifies(self, synthetic_world, tmp_path, capsys) -> None:
        import base64

        log, report_dict, _ = synthetic_world
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report_dict))
        keys_path = tmp_path / "keys.json"
        keys_path.write_text(json.dumps([base64.b64encode(log.spki).decode()]))
        code = cli.main([str(report_path), "--offline", "--keys", str(keys_path)])
        assert code == 0
        out = capsys.readouterr().out
        assert "verified" in out

    def test_bad_report_exit_two(self, tmp_path, capsys) -> None:
        bad = tmp_path / "bad.json"
        bad.write_text("{not json")
        assert cli.main([str(bad), "--offline"]) == 2

    def test_proof_invalid_exit_one(self, tmp_path, capsys) -> None:
        import base64
        import hashlib

        from .conftest import build_ticket, json_bundle, make_synthetic_log, report_json

        log = make_synthetic_log([hashlib.sha256(b"mismatch").digest()])
        node = {"attestationBundle": json_bundle(log, len(log.leaves) - 1, build_ticket(), [])}
        report_path = tmp_path / "report.json"
        keys_path = tmp_path / "keys.json"
        report_path.write_text(json.dumps(report_json([node])))
        keys_path.write_text(json.dumps([base64.b64encode(log.spki).decode()]))
        code = cli.main([str(report_path), "--offline", "--keys", str(keys_path)])
        assert code == 1

    def test_offline_and_save_keys_together_is_an_error(self, tmp_path, capsys) -> None:
        # Regression: this combination must never silently no-op.
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps({"modelRequests": [], "privateCloudComputeRequests": []}))
        keys_out = tmp_path / "keys.json"
        code = cli.main([str(report_path), "--offline", "--save-keys", str(keys_out)])
        assert code == 2
        assert "over the network" in capsys.readouterr().err
        assert not keys_out.exists()

    def test_partial_online_failure_is_never_reported_as_offline(
        self, synthetic_world, tmp_path, capsys, monkeypatch
    ) -> None:
        # Regression: if key-fetch succeeds but log-heads-fetch fails, the run
        # must not claim "offline" while still using (and persisting) live keys.
        import base64

        from pcc_verify.transparency_log import TransparencyLogError

        log, report_dict, _ = synthetic_world
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report_dict))
        keys_out = tmp_path / "keys.json"

        class FakeClient:
            def __init__(self, *a, **kw):
                pass

            def public_key_spkis(self):
                return [log.spki]

            def current_pcc_log_heads(self):
                raise TransparencyLogError("simulated: log heads unreachable")

        monkeypatch.setattr(cli, "TransparencyLogClient", FakeClient)
        code = cli.main([str(report_path), "--save-keys", str(keys_out)])
        assert code == 0
        out, err = capsys.readouterr()
        assert "could not fetch the live transparency log" in err
        assert "Mode: offline" not in out
        assert "verified" in out
        assert keys_out.exists()
        saved = json.loads(keys_out.read_text())
        assert base64.b64encode(log.spki).decode() in saved
