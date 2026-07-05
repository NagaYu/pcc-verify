"""Image4-ticket canonicalization and PCC ``Release`` digest computation.

Apple documents the scheme in the PCC Security Guide, "Release Transparency":
https://security.apple.com/documentation/private-cloud-compute/releasetransparency

    Release ::= SEQUENCE {
        version                 INTEGER(1),
        canonicalApTicket       OCTET STRING,
        canonicalCryptexTickets SET OF OCTET STRING,
    }

    "Personalized tickets are canonicalized by setting the values of all tags
    listed in the ``uniq`` tag of the ticket to ASN.1 NULL (05 00)."

Two details are not spelled out in prose but were confirmed empirically against
Apple-published attestation-bundle data (recomputed digests match the
``dataHash`` committed in the transparency-log leaf; see docs/FEASIBILITY.md):

* Inside an Image4 manifest, each property is ``SEQUENCE { IA5String name,
  value }``; the ``uniq`` property's value is an OCTET STRING containing the
  concatenated four-character codes of the personalized tags (the list includes
  ``uniq`` itself). Every property whose name appears in that list has its
  value element replaced with NULL, wherever it occurs in the manifest.
* The canonical ticket keeps only the manifest *body*: the elements of the
  top-level SEQUENCE up to and including the first SET. The per-node signature
  and certificate elements that follow are dropped (they differ per node even
  for identical software, so they cannot be part of a per-release digest).

The SET OF in ``Release`` is DER-encoded: elements sorted by their encoded
bytes, duplicates removed (it is a set of tickets).
"""

from __future__ import annotations

import hashlib

from . import _der

__all__ = ["CRYPTEX_SLOT_UUID", "Image4Error", "canonicalize_ticket", "release_digest"]

# The SEP sealed-hash register slot that holds cryptex measurements
# ("Finalized SSR value" row of the attestation-bundle appendix):
# https://security.apple.com/documentation/private-cloud-compute/appendix_attestationbundle
CRYPTEX_SLOT_UUID = "5C210D03-972B-433A-AEF7-E68A0249915B"

_IM4M_MAGIC = b"IM4M"


class Image4Error(ValueError):
    """Raised when a ticket does not have the expected Image4 manifest shape."""


def _is_property(node: _der.DerNode) -> bool:
    """A manifest property: SEQUENCE { IA5String name, value }."""
    return (
        node.constructed
        and node.tag == _der.TAG_SEQUENCE
        and len(node.children) == 2
        and node.children[0].tag == _der.TAG_IA5STRING
        and not node.children[0].constructed
    )


def _uniq_tag_names(nodes: list[_der.DerNode]) -> set[bytes]:
    """Extract the set of four-character codes listed in the ``uniq`` property."""
    for node in _der.walk(nodes):
        if _is_property(node) and node.children[0].value == b"uniq":
            value = node.children[1]
            if value.constructed or len(value.value) % 4 != 0 or not value.value:
                raise Image4Error("malformed uniq property")
            payload = value.value
            return {payload[i : i + 4] for i in range(0, len(payload), 4)}
    raise Image4Error("ticket has no uniq property")


def canonicalize_ticket(ticket_der: bytes) -> bytes:
    """Return the canonical form of a personalized Image4 manifest.

    Raises :class:`Image4Error` if the input does not look like an IM4M or the
    canonicalization anchors (``uniq`` property, manifest-body SET) are absent.
    An error here must surface as "could not recompute the release digest" in
    verification output — never as a fabricated pass or fail.
    """
    try:
        roots = _der.parse(ticket_der)
    except _der.DerError as exc:
        raise Image4Error(f"ticket is not well-formed DER: {exc}") from exc
    if len(roots) != 1 or not roots[0].constructed or roots[0].tag != _der.TAG_SEQUENCE:
        raise Image4Error("ticket is not a single DER SEQUENCE")
    top = roots[0]
    if not (
        top.children
        and top.children[0].tag == _der.TAG_IA5STRING
        and top.children[0].value == _IM4M_MAGIC
    ):
        raise Image4Error("ticket does not begin with IM4M magic")

    uniq = _uniq_tag_names([top])

    # Null out every personalized property value, wherever it occurs.
    for node in _der.walk([top]):
        if _is_property(node) and node.children[0].value in uniq:
            node.children[1] = _der.DerNode(_der.TAG_NULL, False, value=b"")

    # Keep only up to and including the manifest body (the first SET); drop the
    # per-node signature and certificates that follow.
    kept: list[_der.DerNode] = []
    saw_body = False
    for child in top.children:
        kept.append(child)
        if child.tag == _der.TAG_SET:
            saw_body = True
            break
    if not saw_body:
        raise Image4Error("ticket has no manifest-body SET")

    return _der.encode(_der.DerNode(top.tag, True, children=kept))


def release_digest(ap_ticket: bytes, cryptex_manifests: list[bytes]) -> bytes:
    """Compute SHA-256 of the DER-encoded canonical ``Release``.

    ``cryptex_manifests`` are the (personalized) cryptex Image4 manifests from
    the attestation bundle's sealed-hash ledger; duplicates collapse because
    ``canonicalCryptexTickets`` is a set.
    """
    ap_canonical = canonicalize_ticket(ap_ticket)
    cryptex_canonicals = {canonicalize_ticket(m) for m in cryptex_manifests}

    def octet_string(payload: bytes) -> _der.DerNode:
        return _der.DerNode(_der.TAG_OCTET_STRING, False, value=payload)

    # DER SET OF: elements ordered by their encoded bytes.
    set_content = b"".join(sorted(_der.encode(octet_string(c)) for c in cryptex_canonicals))
    set_node = _der.DerNode(_der.TAG_SET, False, value=set_content)
    # (encoded manually via value since children are pre-sorted encodings)
    release = _der.DerNode(
        _der.TAG_SEQUENCE,
        True,
        children=[
            _der.DerNode(_der.TAG_INTEGER, False, value=b"\x01"),
            octet_string(ap_canonical),
            set_node,
        ],
    )
    return hashlib.sha256(_der.encode(release)).digest()
