"""Educational 128-bit hash construction built from Blowfish.

This construction is for coursework and demonstrations. It has not been
standardized or independently cryptanalyzed and must not protect real data.
"""

from __future__ import annotations

from blowfish_cipher import BlowfishCipher


MASK64 = 0xFFFFFFFFFFFFFFFF
IV_LEFT = 0x243F6A8885A308D3
IV_RIGHT = 0x13198A2E03707344
DOMAIN_RIGHT = bytes.fromhex("A5A5A5A55A5A5A5AF0F0F0F00F0F0F0F")


def _rotate_left_64(value: int, count: int) -> int:
    count %= 64
    return ((value << count) | (value >> (64 - count))) & MASK64


def _pad(message: bytes) -> bytes:
    """Merkle-Damgard strengthening for 16-byte message blocks."""
    bit_length = len(message) * 8
    padded = bytearray(message)
    padded.append(0x80)
    while len(padded) % 16 != 8:
        padded.append(0)
    padded.extend(bit_length.to_bytes(8, "big"))
    return bytes(padded)


def blowfish_hash128(message: bytes) -> bytes:
    """Return a deterministic 128-bit educational digest."""
    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")

    left_state = IV_LEFT
    right_state = IV_RIGHT

    padded = _pad(message)
    for offset in range(0, len(padded), 16):
        block = padded[offset : offset + 16]
        left_message = int.from_bytes(block[:8], "big")
        right_message = int.from_bytes(block[8:], "big")

        left_cipher = BlowfishCipher(block)
        right_key = bytes(a ^ b for a, b in zip(block, DOMAIN_RIGHT))
        right_cipher = BlowfishCipher(right_key)

        left_input = (left_state ^ right_message).to_bytes(8, "big")
        right_input = (right_state ^ left_message).to_bytes(8, "big")
        left_value = int.from_bytes(left_cipher.encrypt_block(left_input), "big")
        right_value = int.from_bytes(right_cipher.encrypt_block(right_input), "big")

        mixed_left = left_value ^ left_state ^ left_message
        mixed_right = right_value ^ right_state ^ right_message
        left_state = (mixed_left ^ _rotate_left_64(mixed_right, 17)) & MASK64
        right_state = (mixed_right ^ _rotate_left_64(mixed_left, 41)) & MASK64

    return left_state.to_bytes(8, "big") + right_state.to_bytes(8, "big")


def avalanche_distance(first: bytes, second: bytes) -> int:
    """Count differing bits in two equal-length byte strings."""
    if len(first) != len(second):
        raise ValueError("digests must have equal length")
    return sum((left ^ right).bit_count() for left, right in zip(first, second))
