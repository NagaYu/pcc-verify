"""Transparency-log client tests.

Request-encoding and host-allowlist tests run offline. Tests marked
``network`` exercise Apple's live researcher endpoints and are deselected by
default (see CONTRIBUTING.md); run them with ``pytest -m network``.
"""

from __future__ import annotations

import pytest

from pcc_verify import _protobuf
from pcc_verify.transparency_log import (
    TransparencyLogClient,
    TransparencyLogError,
)


class TestHostAllowlist:
    def test_rejects_non_apple_host(self) -> None:
        client = TransparencyLogClient()
        with pytest.raises(TransparencyLogError):
            client._check_host("https://evil.example.com/at_researcher/log_head")

    def test_rejects_lookalike_host(self) -> None:
        client = TransparencyLogClient()
        with pytest.raises(TransparencyLogError):
            client._check_host("https://notapple.com/x")
        with pytest.raises(TransparencyLogError):
            client._check_host("https://apple.com.evil.example/x")

    def test_rejects_http(self) -> None:
        client = TransparencyLogClient()
        with pytest.raises(TransparencyLogError):
            client._check_host("http://kttcc-prod.ess.apple.com/at_researcher/log_head")

    def test_accepts_apple_host(self) -> None:
        TransparencyLogClient()._check_host(
            "https://kttcc-prod.ess.apple.com:443/at_researcher/log_head"
        )


class TestRedirectRefusal:
    def test_opener_refuses_redirects(self) -> None:
        # Regression: _check_host only validates the original URL; Python's
        # default urlopen() otherwise follows a redirect Location header
        # without re-checking it. Exercise the actual opener (bypassing
        # _check_host, which cannot be satisfied by a local test server) to
        # confirm the installed _NoRedirectHandler refuses to follow it.
        import http.server
        import threading
        import urllib.request

        class RedirectingHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(302)
                self.send_header("Location", "http://example.invalid/elsewhere")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), RedirectingHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = TransparencyLogClient()
            request = urllib.request.Request(f"http://127.0.0.1:{server.server_port}/")
            with pytest.raises(TransparencyLogError, match="refusing to follow"):
                client._opener.open(request, timeout=5)
        finally:
            server.shutdown()
            thread.join(timeout=5)


class TestRequestEncoding:
    def test_log_head_request_shape(self) -> None:
        # LogHeadRequest {1: version=3, 2: treeId, 4: revision(-1), 5: uuid}
        body = (
            _protobuf.encode_field_varint(1, 3)
            + _protobuf.encode_field_varint(2, 424242)
            + _protobuf.encode_field_varint(4, -1)
            + _protobuf.encode_field_bytes(5, b"uuid")
        )
        fields = _protobuf.decode(body)
        assert _protobuf.first_varint(fields, 1) == 3
        assert _protobuf.first_varint(fields, 2) == 424242
        assert _protobuf.first_varint(fields, 4) == 2**64 - 1  # int64 -1 on the wire


def _self_signed_cert_der() -> bytes:
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(Encoding.DER)


class TestPublicKeySpkisFallback:
    def test_list_trees_not_called_when_primary_succeeds(self, monkeypatch) -> None:
        # Regression: list_trees() must be a true fallback (only when the
        # primary endpoint yields nothing), not an unconditional extra
        # network round trip on every call.
        client = TransparencyLogClient()
        calls = []
        monkeypatch.setattr(client, "_endpoint", lambda key: "https://x.apple.com/" + key)
        cert_der = _self_signed_cert_der()

        def fake_post(url, body):
            calls.append("post")
            return _protobuf.encode_field_varint(1, 1) + _protobuf.encode_field_bytes(2, cert_der)

        monkeypatch.setattr(client, "_post", fake_post)

        def fail_list_trees():
            calls.append("list_trees")
            raise TransparencyLogError("should not be called")

        monkeypatch.setattr(client, "list_trees", fail_list_trees)
        spkis = client.public_key_spkis()
        assert len(spkis) == 1
        assert calls == ["post"]

    def test_combined_error_when_both_sources_fail(self, monkeypatch) -> None:
        client = TransparencyLogClient()

        def fail_post(url, body):
            raise TransparencyLogError("primary down")

        def fail_list_trees():
            raise TransparencyLogError("fallback down")

        monkeypatch.setattr(client, "_endpoint", lambda key: "https://x.apple.com/" + key)
        monkeypatch.setattr(client, "_post", fail_post)
        monkeypatch.setattr(client, "list_trees", fail_list_trees)
        with pytest.raises(TransparencyLogError, match=r"primary down.*fallback down"):
            client.public_key_spkis()


@pytest.mark.network
class TestLiveEndpoints:
    """Live checks against Apple's production researcher API."""

    def test_discovery_and_log_head(self) -> None:
        client = TransparencyLogClient()
        endpoints = client.endpoints()
        assert "at-researcher-log-head" in endpoints
        trees = client.list_trees()
        pcc_trees = [t for t in trees if t.application == 5]
        assert pcc_trees, "no PCC trees served?"
        head = client.log_head(pcc_trees[0].tree_id)
        assert head.log_head.log_size > 0
        assert len(head.log_head.log_head_hash) == 32

    def test_public_keys(self) -> None:
        client = TransparencyLogClient()
        spkis = client.public_key_spkis()
        assert spkis
        assert all(s.startswith(b"\x30") for s in spkis)
