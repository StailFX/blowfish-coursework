"""Coursework only. Davies–Meyer with 16-byte input blocks and a 64-bit state."""

from blowfish_cipher import BlowfishCipher
from blowfish_hash128 import _pad


def davies_meyer(message: bytes) -> bytes:
    state = bytes(8)
    padded = _pad(message)
    for pos in range(0, len(padded), 16):
        cipher = BlowfishCipher(padded[pos : pos + 16])
        encrypted = cipher.encrypt_block(state)
        state = bytes(a ^ b for a, b in zip(encrypted, state))
    return state


def tag_for(mac_key: bytes, data: bytes) -> bytes:
    """HMAC specialized to a fixed 16-byte key and the coursework hash."""
    if len(mac_key) != 16:
        raise ValueError("expected 16-byte authentication key")
    inner = bytes(x ^ 0x36 for x in mac_key)
    outer = bytes(x ^ 0x5C for x in mac_key)
    return davies_meyer(outer + davies_meyer(inner + data))
