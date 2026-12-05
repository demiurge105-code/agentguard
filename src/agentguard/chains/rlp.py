"""Minimal Recursive Length Prefix (RLP) encoder for EVM transaction payloads.

Only the byte-string and list types required by Ethereum's RLP specification
are supported. Integers must be converted to minimal big-endian byte strings
by the caller.
"""

from __future__ import annotations


def _length_prefix(length: int, short_offset: int, long_offset: int) -> bytes:
    if length < 56:
        return bytes((short_offset + length,))
    encoded_length = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((long_offset + len(encoded_length),)) + encoded_length


def rlp_encode(value: bytes | list[object] | tuple[object, ...]) -> bytes:
    """Encode a byte string or nested list/tuple using Ethereum RLP."""
    if isinstance(value, bytes):
        if len(value) == 1 and value[0] < 0x80:
            return value
        return _length_prefix(len(value), 0x80, 0xB7) + value

    if isinstance(value, (list, tuple)):
        payload = b"".join(rlp_encode(item) for item in value)
        return _length_prefix(len(payload), 0xC0, 0xF7) + payload

    raise TypeError("RLP values must be bytes, lists, or tuples.")
