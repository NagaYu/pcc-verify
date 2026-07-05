"""Minimal ASN.1 DER parser and serializer.

Only what Image4-manifest canonicalization and Release construction need:
faithful round-tripping of definite-length DER (including multi-byte "high"
tag numbers used by Image4 private-class tags), plus re-encoding after a
subtree is replaced.

This is an independent implementation of the DER encoding rules
(ITU-T X.690); it contains no Apple code.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = ["DerError", "DerNode", "encode", "encode_many", "parse", "walk"]

TAG_INTEGER = b"\x02"
TAG_OCTET_STRING = b"\x04"
TAG_NULL = b"\x05"
TAG_IA5STRING = b"\x16"
TAG_SEQUENCE = b"\x30"
TAG_SET = b"\x31"


class DerError(ValueError):
    """Raised when a buffer is not well-formed definite-length DER."""


@dataclass
class DerNode:
    """One TLV element. ``tag`` keeps the raw identifier octets verbatim."""

    tag: bytes
    constructed: bool
    children: list[DerNode] = field(default_factory=list)
    value: bytes = b""


def _read_tag(buf: bytes, i: int) -> tuple[bytes, bool, int]:
    if i >= len(buf):
        raise DerError("truncated tag")
    start = i
    first = buf[i]
    i += 1
    if first & 0x1F == 0x1F:  # high tag number form: continues while bit 7 set
        while i < len(buf) and buf[i] & 0x80:
            i += 1
        if i >= len(buf):
            raise DerError("truncated high tag number")
        i += 1
    return buf[start:i], bool(first & 0x20), i


def _read_length(buf: bytes, i: int) -> tuple[int, int]:
    if i >= len(buf):
        raise DerError("truncated length")
    first = buf[i]
    i += 1
    if first < 0x80:
        return first, i
    if first == 0x80:
        raise DerError("indefinite length is not allowed in DER")
    count = first & 0x7F
    if i + count > len(buf):
        raise DerError("truncated long-form length")
    return int.from_bytes(buf[i : i + count], "big"), i + count


def parse(buf: bytes) -> list[DerNode]:
    """Parse a buffer containing zero or more concatenated DER elements."""
    nodes: list[DerNode] = []
    i = 0
    while i < len(buf):
        node, i = _parse_one(buf, i)
        nodes.append(node)
    return nodes


def _parse_one(buf: bytes, i: int) -> tuple[DerNode, int]:
    tag, constructed, i = _read_tag(buf, i)
    length, i = _read_length(buf, i)
    if i + length > len(buf):
        raise DerError("element length exceeds buffer")
    content = buf[i : i + length]
    i += length
    if constructed:
        return DerNode(tag, True, children=parse(content)), i
    return DerNode(tag, False, value=content), i


def _encode_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def encode(node: DerNode) -> bytes:
    content = encode_many(node.children) if node.constructed else node.value
    return node.tag + _encode_length(len(content)) + content


def encode_many(nodes: list[DerNode]) -> bytes:
    return b"".join(encode(n) for n in nodes)


def walk(nodes: list[DerNode]):  # type: ignore[no-untyped-def]
    """Yield every node in the forest, depth-first."""
    for node in nodes:
        yield node
        if node.constructed:
            yield from walk(node.children)
