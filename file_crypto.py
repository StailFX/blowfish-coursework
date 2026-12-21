"""Educational CBC file encryption with a keyed integrity tag."""

from __future__ import annotations
from pathlib import Path
from blowfish_cipher import BlowfishCipher
from integrity import tag_for
from secrets import compare_digest, token_bytes

MAGIC = b"BF02"
BLOCK = 8


def _pad(data: bytes) -> bytes:
    n = BLOCK - (len(data) % BLOCK)
    return data + bytes([n]) * n


def _unpad(data: bytes) -> bytes:
    if not data or len(data) % BLOCK:
        raise ValueError("invalid padded data")
    n = data[-1]
    if n < 1 or n > BLOCK or data[-n:] != bytes([n]) * n:
        raise ValueError("invalid padding")
    return data[:-n]


def _cbc_encrypt(data: bytes, cipher: BlowfishCipher, iv: bytes) -> bytes:
    out = bytearray()
    prev = iv
    for pos in range(0, len(data), BLOCK):
        block = bytes(a ^ b for a, b in zip(data[pos : pos + BLOCK], prev))
        prev = cipher.encrypt_block(block)
        out.extend(prev)
    return bytes(out)


def _cbc_decrypt(data: bytes, cipher: BlowfishCipher, iv: bytes) -> bytes:
    out = bytearray()
    prev = iv
    for pos in range(0, len(data), BLOCK):
        block = data[pos : pos + BLOCK]
        plain = cipher.decrypt_block(block)
        out.extend(bytes(a ^ b for a, b in zip(plain, prev)))
        prev = block
    return bytes(out)


def _keys(master: bytes) -> tuple[bytes, bytes]:
    """Derive two separate coursework subkeys from four distinct blocks."""
    cipher = BlowfishCipher(master)
    stream = b"".join(cipher.encrypt_block(i.to_bytes(8, "big")) for i in range(4))
    return stream[:16], stream[16:]


def encrypt_bytes(data: bytes, key: bytes, iv: bytes | None = None) -> bytes:
    """Omit iv outside deterministic tests."""
    if iv is None:
        iv = token_bytes(BLOCK)
    if len(iv) != BLOCK:
        raise ValueError("IV must contain 8 bytes")
    enc_key, mac_key = _keys(key)
    ciphertext = _cbc_encrypt(_pad(data), BlowfishCipher(enc_key), iv)
    payload = MAGIC + iv + ciphertext
    return payload + tag_for(mac_key, payload)


def decrypt_bytes(package: bytes, key: bytes) -> bytes:
    if len(package) < 28 or package[:4] != MAGIC or (len(package) - 20) % BLOCK:
        raise ValueError("invalid encrypted file")
    enc_key, mac_key = _keys(key)
    payload, tag = package[:-8], package[-8:]
    if not compare_digest(tag_for(mac_key, payload), tag):
        raise ValueError("integrity check failed")
    return _unpad(_cbc_decrypt(payload[12:], BlowfishCipher(enc_key), payload[4:12]))


def encrypt_file(
    source: str | Path, target: str | Path, key: bytes, iv: bytes | None = None
) -> None:
    Path(target).write_bytes(encrypt_bytes(Path(source).read_bytes(), key, iv))


def decrypt_file(source: str | Path, target: str | Path, key: bytes) -> None:
    Path(target).write_bytes(decrypt_bytes(Path(source).read_bytes(), key))
