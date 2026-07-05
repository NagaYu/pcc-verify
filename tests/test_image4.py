"""Canonicalization and Release-digest tests against independently built vectors."""

from __future__ import annotations

import hashlib

import pytest

from pcc_verify import _image4

from .conftest import (
    build_ticket,
    canonical_ticket_expected,
    prop,
    release_der,
)


class TestCanonicalize:
    def test_matches_independent_construction(self) -> None:
        ticket = build_ticket()
        assert _image4.canonicalize_ticket(ticket) == canonical_ticket_expected()

    def test_signature_and_certs_are_dropped(self) -> None:
        with_sig = build_ticket(include_signature=True)
        without_sig = build_ticket(include_signature=False)
        assert _image4.canonicalize_ticket(with_sig) == _image4.canonicalize_ticket(without_sig)

    def test_two_personalizations_same_canonical_form(self) -> None:
        a = build_ticket(ecid=b"\x02\x04\x11\x11\x11\x11", nonce=b"\x04\x04\x01\x02\x03\x04")
        b = build_ticket(ecid=b"\x02\x04\x22\x22\x22\x22", nonce=b"\x04\x04\x05\x06\x07\x08")
        assert _image4.canonicalize_ticket(a) == _image4.canonicalize_ticket(b)

    def test_non_personalized_properties_survive(self) -> None:
        extra = prop("DGST", b"\x04\x02\xab\xcd")
        canonical = _image4.canonicalize_ticket(build_ticket(extra_object=extra))
        assert extra in canonical

    def test_missing_uniq_raises(self) -> None:
        with pytest.raises(_image4.Image4Error):
            _image4.canonicalize_ticket(build_ticket(include_uniq=False))

    def test_garbage_raises(self) -> None:
        with pytest.raises(_image4.Image4Error):
            _image4.canonicalize_ticket(b"not der at all")

    def test_wrong_magic_raises(self) -> None:
        ticket = build_ticket().replace(b"IM4M", b"IM4R")
        with pytest.raises(_image4.Image4Error):
            _image4.canonicalize_ticket(ticket)


class TestReleaseDigest:
    def test_matches_independent_construction(self) -> None:
        ap = build_ticket()
        cryptexes = [build_ticket(board=b"\x02\x01\x07"), build_ticket(board=b"\x02\x01\x08")]
        expected = hashlib.sha256(
            release_der(
                canonical_ticket_expected(),
                [
                    canonical_ticket_expected(board=b"\x02\x01\x07"),
                    canonical_ticket_expected(board=b"\x02\x01\x08"),
                ],
            )
        ).digest()
        assert _image4.release_digest(ap, cryptexes) == expected

    def test_duplicate_cryptexes_collapse(self) -> None:
        ap = build_ticket()
        one = build_ticket(board=b"\x02\x01\x07")
        # two personalizations of the same software are one set element
        other = build_ticket(board=b"\x02\x01\x07", ecid=b"\x02\x04\x99\x99\x99\x99")
        assert _image4.release_digest(ap, [one, other]) == _image4.release_digest(ap, [one])

    def test_cryptex_order_is_irrelevant(self) -> None:
        ap = build_ticket()
        a = build_ticket(board=b"\x02\x01\x07")
        b = build_ticket(board=b"\x02\x01\x08")
        assert _image4.release_digest(ap, [a, b]) == _image4.release_digest(ap, [b, a])
