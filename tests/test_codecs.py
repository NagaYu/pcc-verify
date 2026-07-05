"""Unit tests for the internal protobuf-wire and DER codecs."""

from __future__ import annotations

import pytest

from pcc_verify import _der, _protobuf

from .conftest import pb_field_bytes, pb_field_varint, tlv


class TestProtobuf:
    def test_varint_roundtrip(self) -> None:
        for value in (0, 1, 127, 128, 300, 2**32, 2**63, 2**64 - 1):
            encoded = _protobuf.encode_varint(value)
            decoded, offset = _protobuf.decode_varint(encoded, 0)
            assert decoded == value
            assert offset == len(encoded)

    def test_negative_int64_encodes_as_twos_complement(self) -> None:
        encoded = _protobuf.encode_varint(-1)
        assert len(encoded) == 10  # int64 -1 is ten varint bytes
        decoded, _ = _protobuf.decode_varint(encoded, 0)
        assert decoded == 2**64 - 1

    def test_decode_message(self) -> None:
        buf = pb_field_varint(1, 5) + pb_field_bytes(2, b"abc") + pb_field_bytes(2, b"def")
        fields = _protobuf.decode(buf)
        assert _protobuf.first_varint(fields, 1) == 5
        assert _protobuf.repeated_bytes(fields, 2) == [b"abc", b"def"]
        assert _protobuf.first_bytes(fields, 9) is None

    def test_truncated_message_raises(self) -> None:
        buf = pb_field_bytes(1, b"abcdef")[:-2]
        with pytest.raises(_protobuf.DecodeError):
            _protobuf.decode(buf)

    def test_truncated_varint_raises(self) -> None:
        with pytest.raises(_protobuf.DecodeError):
            _protobuf.decode(b"\x08\xff")

    def test_group_wire_types_rejected(self) -> None:
        with pytest.raises(_protobuf.DecodeError):
            _protobuf.decode(b"\x0b")  # field 1, wire type 3 (SGROUP)


class TestDer:
    def test_roundtrip_preserves_bytes(self) -> None:
        buf = tlv(b"\x30", tlv(b"\x16", b"IM4M") + b"\x02\x01\x00" + tlv(b"\x04", b"\xff" * 200))
        nodes = _der.parse(buf)
        assert _der.encode_many(nodes) == buf

    def test_high_tag_number_roundtrip(self) -> None:
        # Image4 encodes 4CC property containers as private-class multi-byte
        # tags, e.g. ff 86 8b b9 ca 31 (tag number = 4CC "ane1" as an integer;
        # base-128 continuation bytes end with a byte whose top bit is clear)
        tag = b"\xff\x86\x8b\xb9\xca\x31"
        inner = tlv(b"\x16", b"ABCD") + b"\x05\x00"
        buf = tag + bytes([len(inner)]) + inner
        nodes = _der.parse(buf)
        assert nodes[0].tag == tag
        assert nodes[0].constructed
        assert _der.encode_many(nodes) == buf

    def test_long_form_length_roundtrip(self) -> None:
        buf = tlv(b"\x04", b"\x00" * 300)
        assert _der.encode_many(_der.parse(buf)) == buf

    def test_indefinite_length_rejected(self) -> None:
        with pytest.raises(_der.DerError):
            _der.parse(b"\x30\x80\x00\x00")

    def test_truncated_rejected(self) -> None:
        with pytest.raises(_der.DerError):
            _der.parse(b"\x04\x05abc")
