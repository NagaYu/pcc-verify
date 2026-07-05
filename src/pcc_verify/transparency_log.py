"""Client for Apple's public transparency-log researcher endpoints.

Access mechanism (documented in the PCC Security Guide, "Appendix:
Transparency Log" and "Inspecting Releases",
https://security.apple.com/documentation/private-cloud-compute/, and confirmed
live while building this tool):

1. Bootstrap: ``GET https://init-kt-prod.ess.apple.com/init/getBag?ix=3&p=atresearch``
   returns a signed property list ("KT init bag") whose ``bag`` maps service
   keys to endpoint URLs. No authentication is required for the production
   researcher endpoints.
2. The bag keys used here: ``at-researcher-list-trees``,
   ``at-researcher-log-head``, ``at-researcher-public-keys`` (others exist:
   log-leaves, inclusion/consistency proofs).
3. Requests are ``POST`` with ``Content-Type: application/protobuf``. Message
   field numbers follow the researcher/auditor protocol shipped in Apple's
   public ``apple/security-pcc`` repository (used as protocol documentation
   only; no Apple code is included here) and the Transparency Log appendix:
   ``ProtocolVersion`` fields are 3 and ``Application`` for PCC is 5.

Privacy: this module talks ONLY to the Apple hosts discovered from the init
bag (enforced by an allowlist) and never sends any data from the user's
report. Requests contain nothing but protocol constants and tree identifiers.
"""

from __future__ import annotations

import plistlib
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import _protobuf
from .report_parser import APPLICATION_PCC, LogHead, Signature, SignedLogHead, _parse_log_head

__all__ = [
    "DEFAULT_INIT_BAG_URL",
    "TransparencyLogClient",
    "TransparencyLogError",
    "TreeInfo",
]

DEFAULT_INIT_BAG_URL = "https://init-kt-prod.ess.apple.com/init/getBag?ix=3&p=atresearch"
_ALLOWED_HOST_SUFFIX = ".apple.com"
_CONTENT_TYPE = "application/protobuf"
_PROTOCOL_VERSION = 3  # "The value for ProtocolVersion fields is 3" (appendix)

# Status enum (Transparency Log appendix)
_STATUS_OK = 1
_STATUS_NAMES = {
    0: "UNKNOWN_STATUS",
    1: "OK",
    3: "MUTATION_PENDING",
    4: "ALREADY_EXISTS",
    5: "INTERNAL_ERROR",
    6: "INVALID_REQUEST",
    7: "NOT_FOUND",
}


class TransparencyLogError(RuntimeError):
    """Raised when the live transparency log cannot be queried."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse to follow HTTP redirects.

    ``_check_host`` only validates the URL a request is made to; Python's
    default opener otherwise follows a 3xx response's Location header
    transparently, without re-checking it against the Apple-hosts allowlist.
    None of the documented researcher endpoints are expected to redirect, so
    refusing outright preserves the allowlist's guarantee end-to-end.
    """

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise TransparencyLogError(
            f"refusing to follow HTTP redirect ({code}) to {newurl!r}; "
            "pcc-verify does not follow redirects from Apple's endpoints"
        )


@dataclass(frozen=True)
class TreeInfo:
    tree_id: int
    log_type: int
    application: int
    public_key_spki: bytes | None


class TransparencyLogClient:
    def __init__(
        self,
        init_bag_url: str = DEFAULT_INIT_BAG_URL,
        timeout: float = 20.0,
        user_agent: str = "pcc-verify (+https://github.com/NagaYu/pcc-verify)",
    ) -> None:
        self._init_bag_url = init_bag_url
        self._timeout = timeout
        self._user_agent = user_agent
        self._endpoints: dict[str, str] | None = None
        self._ssl_context = ssl.create_default_context()
        self._opener = urllib.request.build_opener(
            _NoRedirectHandler, urllib.request.HTTPSHandler(context=self._ssl_context)
        )

    # -- transport ---------------------------------------------------------

    def _check_host(self, url: str) -> None:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
        if parsed.scheme != "https" or not (
            host.endswith(_ALLOWED_HOST_SUFFIX) or host == _ALLOWED_HOST_SUFFIX.lstrip(".")
        ):
            raise TransparencyLogError(
                f"refusing non-Apple or non-HTTPS endpoint: {url!r} "
                "(pcc-verify only ever talks to Apple's transparency-log hosts)"
            )

    def _get(self, url: str) -> bytes:
        self._check_host(url)
        request = urllib.request.Request(  # noqa: S310 - https+host enforced above
            url, headers={"User-Agent": self._user_agent}
        )
        return self._send(request, url)

    def _post(self, url: str, body: bytes) -> bytes:
        self._check_host(url)
        request = urllib.request.Request(  # noqa: S310 - https+host enforced above
            url,
            data=body,
            method="POST",
            headers={"User-Agent": self._user_agent, "Content-Type": _CONTENT_TYPE},
        )
        return self._send(request, url)

    def _send(self, request: urllib.request.Request, url: str) -> bytes:
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                return bytes(response.read())
        except urllib.error.HTTPError as exc:
            raise TransparencyLogError(f"{url}: HTTP {exc.code}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise TransparencyLogError(f"{url}: {exc}") from exc

    # -- endpoint discovery --------------------------------------------------

    def endpoints(self) -> dict[str, str]:
        """Fetch and cache the KT init bag's service-key -> URL map."""
        if self._endpoints is not None:
            return self._endpoints
        raw = self._get(self._init_bag_url)
        try:
            outer = plistlib.loads(raw)
            # The init bag is a plist whose "bag" value is itself a plist.
            inner = outer.get("bag") if isinstance(outer, dict) else None
            bag = plistlib.loads(inner) if isinstance(inner, bytes) else outer
        except Exception as exc:  # plistlib raises various types
            raise TransparencyLogError(f"init bag is not a parseable plist: {exc}") from exc
        if not isinstance(bag, dict):
            raise TransparencyLogError("init bag has unexpected structure")
        endpoints = {
            key: value
            for key, value in bag.items()
            if isinstance(key, str) and key.startswith("at-researcher-") and isinstance(value, str)
        }
        if not endpoints:
            raise TransparencyLogError("init bag contains no at-researcher-* endpoints")
        for url in endpoints.values():
            self._check_host(url)
        self._endpoints = endpoints
        return endpoints

    def _endpoint(self, key: str) -> str:
        endpoints = self.endpoints()
        if key not in endpoints:
            raise TransparencyLogError(f"init bag has no {key!r} endpoint")
        return endpoints[key]

    # -- researcher API ------------------------------------------------------

    @staticmethod
    def _expect_ok(fields: _protobuf.FieldMap, what: str) -> None:
        status = _protobuf.first_varint(fields, 1)
        if status != _STATUS_OK:
            name = _STATUS_NAMES.get(status, str(status))
            raise TransparencyLogError(f"{what}: server returned status {name}")

    def list_trees(self) -> list[TreeInfo]:
        """ListTrees: enumerate the trees the log currently serves.

        Request: ``{1: ProtocolVersion, 2: requestUuid}``; response
        ``{1: status, 2: repeated Tree}`` with Tree ``{1: treeId, 3: logType,
        5: application, 8: publicKey DER SPKI}`` (researcher/auditor protocol).
        """
        body = _protobuf.encode_field_varint(1, _PROTOCOL_VERSION) + _protobuf.encode_field_bytes(
            2, str(uuid.uuid4()).encode()
        )
        raw = self._post(self._endpoint("at-researcher-list-trees"), body)
        fields = _protobuf.decode(raw)
        self._expect_ok(fields, "list-trees")
        trees = []
        for tree_buf in _protobuf.repeated_bytes(fields, 2):
            tree = _protobuf.decode(tree_buf)
            trees.append(
                TreeInfo(
                    tree_id=_protobuf.first_varint(tree, 1),
                    log_type=_protobuf.first_varint(tree, 3),
                    application=_protobuf.first_varint(tree, 5),
                    public_key_spki=_protobuf.first_bytes(tree, 8),
                )
            )
        return trees

    def log_head(self, tree_id: int, revision: int = -1) -> SignedLogHead:
        """LogHead: fetch the (latest) signed log head for a tree.

        Request ``{1: ProtocolVersion, 2: treeId, 4: revision(-1 = latest),
        5: requestUuid}``; response ``{1: status, 4: SignedObject}``.
        """
        body = (
            _protobuf.encode_field_varint(1, _PROTOCOL_VERSION)
            + _protobuf.encode_field_varint(2, tree_id)
            + _protobuf.encode_field_varint(4, revision)
            + _protobuf.encode_field_bytes(5, str(uuid.uuid4()).encode())
        )
        raw = self._post(self._endpoint("at-researcher-log-head"), body)
        fields = _protobuf.decode(raw)
        self._expect_ok(fields, "log-head")
        signed = _protobuf.first_bytes(fields, 4)
        if signed is None:
            raise TransparencyLogError("log-head: response has no SignedObject")
        signed_fields = _protobuf.decode(signed)
        object_bytes = _protobuf.first_bytes(signed_fields, 1) or b""
        signature_bytes = _protobuf.first_bytes(signed_fields, 2) or b""
        signature_fields = _protobuf.decode(signature_bytes)
        return SignedLogHead(
            object_bytes=object_bytes,
            signature=Signature(
                signature=_protobuf.first_bytes(signature_fields, 1) or b"",
                signing_key_spki_hash=_protobuf.first_bytes(signature_fields, 2) or b"",
                algorithm=_protobuf.first_varint(signature_fields, 3),
            ),
            log_head=_parse_log_head(object_bytes),
        )

    def public_key_spkis(self) -> list[bytes]:
        """Collect log-signing public keys (DER SPKI) for PCC.

        Primary source: the ``at-researcher-public-keys`` endpoint, which
        returns DER *certificates* (``{1: status, 2: repeated appLeafs,
        3: repeated tltLeafs, 4: repeated intermediates}``); SPKIs are
        extracted from them. ``list_trees()`` (which also carries a
        per-tree public key) is consulted only as a true fallback, when the
        primary endpoint yields nothing — not merged in unconditionally, so a
        successful primary fetch is never silently diluted or doubled up
        with a redundant second network round trip.
        """
        spkis: list[bytes] = []
        primary_error: TransparencyLogError | None = None
        body = (
            _protobuf.encode_field_varint(1, _PROTOCOL_VERSION)
            + _protobuf.encode_field_varint(2, APPLICATION_PCC)
            + _protobuf.encode_field_bytes(3, str(uuid.uuid4()).encode())
        )
        try:
            raw = self._post(self._endpoint("at-researcher-public-keys"), body)
            fields = _protobuf.decode(raw)
            self._expect_ok(fields, "public-keys")
            for field_number in (2, 3):
                for cert_der in _protobuf.repeated_bytes(fields, field_number):
                    spki = _spki_from_certificate(cert_der)
                    if spki is not None:
                        spkis.append(spki)
        except TransparencyLogError as exc:
            primary_error = exc
        if not spkis:
            try:
                for tree in self.list_trees():
                    if tree.public_key_spki:
                        spkis.append(tree.public_key_spki)
            except TransparencyLogError as exc:
                if primary_error is not None:
                    raise TransparencyLogError(
                        f"public keys unavailable: primary endpoint failed "
                        f"({primary_error}); tree-listing fallback also failed ({exc})"
                    ) from exc
                raise
        if not spkis:
            raise TransparencyLogError("no log public keys could be fetched")
        # dedupe, preserving order
        seen: set[bytes] = set()
        unique = []
        for spki in spkis:
            if spki not in seen:
                seen.add(spki)
                unique.append(spki)
        return unique

    def current_pcc_log_heads(self) -> dict[int, tuple[int, int]]:
        """Live (logSize, revision) for every PCC AT tree currently served."""
        heads: dict[int, tuple[int, int]] = {}
        for tree in self.list_trees():
            if tree.application != APPLICATION_PCC:
                continue
            try:
                head: LogHead = self.log_head(tree.tree_id).log_head
            except TransparencyLogError:
                continue
            heads[tree.tree_id] = (head.log_size, head.revision)
        return heads


def _spki_from_certificate(cert_der: bytes) -> bytes | None:
    try:
        cert = x509.load_der_x509_certificate(cert_der)
        return cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except (ValueError, TypeError):
        return None
