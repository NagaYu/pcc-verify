"""Minimal Protocol Buffers wire-format codec (no generated code, no schema files).

pcc-verify deliberately does not vendor or generate code from any ``.proto`` file.
Message layouts are hand-written from the field numbers documented in Apple's
public PCC Security Guide (see citations at each use site), and this module only
implements the standard protobuf wire format:
https://protobuf.dev/programming-guides/encoding/

Wire types used by the PCC transparency-log protocol: VARINT (0), I64 (1),
LEN (2), I32 (5).
"""

from __future__ import annotations

__all__ = [
    "DecodeError",
    "FieldMap",
    "decode",
    "decode_varint",
    "encode_field_bytes",
    "encode_field_varint",
    "encode_varint",
    "first_bytes",
    "first_varint",
    "repeated_bytes",
]


class DecodeError(ValueError):
    """Raised when a buffer is not a well-formed protobuf message."""


# field number -> list of (wire_type, value); value is int for VARINT and
# bytes for I64/LEN/I32.
FieldMap = dict[int, list[tuple[int, "int | bytes"]]]


def decode_varint(buf: bytes, offset: int) -> tuple[int, int]:
    """Decode a base-128 varint at ``offset``; return (value, next_offset)."""
    result = 0
    shift = 0
    i = offset
    while True:
        if i >= len(buf):
            raise DecodeError("truncated varint")
        if shift > 63:
            raise DecodeError("varint exceeds 64 bits")
        byte = buf[i]
        i += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result & 0xFFFFFFFFFFFFFFFF, i
        shift += 7


def encode_varint(value: int) -> bytes:
    """Encode a non-negative integer (or an int64 given as two's complement)."""
    if value < 0:
        # protobuf encodes negative int32/int64 as 64-bit two's complement
        value &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def decode(buf: bytes) -> FieldMap:
    """Decode one message into a map of field number -> [(wire_type, value)]."""
    fields: FieldMap = {}
    i = 0
    while i < len(buf):
        tag, i = decode_varint(buf, i)
        field_number, wire_type = tag >> 3, tag & 7
        if field_number == 0:
            raise DecodeError("field number 0 is invalid")
        value: int | bytes
        if wire_type == 0:  # VARINT
            value, i = decode_varint(buf, i)
        elif wire_type == 2:  # LEN
            length, i = decode_varint(buf, i)
            if i + length > len(buf):
                raise DecodeError("truncated length-delimited field")
            value = buf[i : i + length]
            i += length
        elif wire_type == 1:  # I64
            if i + 8 > len(buf):
                raise DecodeError("truncated fixed64 field")
            value = buf[i : i + 8]
            i += 8
        elif wire_type == 5:  # I32
            if i + 4 > len(buf):
                raise DecodeError("truncated fixed32 field")
            value = buf[i : i + 4]
            i += 4
        else:
            raise DecodeError(f"unsupported wire type {wire_type}")
        fields.setdefault(field_number, []).append((wire_type, value))
    return fields


def encode_field_varint(field_number: int, value: int) -> bytes:
    return encode_varint(field_number << 3 | 0) + encode_varint(value)


def encode_field_bytes(field_number: int, value: bytes) -> bytes:
    return encode_varint(field_number << 3 | 2) + encode_varint(len(value)) + value


def first_varint(fields: FieldMap, field_number: int, default: int = 0) -> int:
    """Return the first VARINT value of a field, or ``default`` if absent."""
    for wire_type, value in fields.get(field_number, []):
        if wire_type == 0 and isinstance(value, int):
            return value
    return default


def first_bytes(fields: FieldMap, field_number: int) -> bytes | None:
    """Return the first LEN value of a field, or ``None`` if absent."""
    for wire_type, value in fields.get(field_number, []):
        if wire_type == 2 and isinstance(value, bytes):
            return value
    return None


def repeated_bytes(fields: FieldMap, field_number: int) -> list[bytes]:
    """Return all LEN values of a field, in order."""
    return [v for wt, v in fields.get(field_number, []) if wt == 2 and isinstance(v, bytes)]
