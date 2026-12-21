"""Educational CBC file encryption with a keyed integrity tag."""
from __future__ import annotations
from pathlib import Path
from blowfish_cipher import BlowfishCipher
from blowfish_hash128 import blowfish_hash128

MAGIC = b"BF01"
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
    out = bytearray(); prev = iv
    for pos in range(0, len(data), BLOCK):
        block = bytes(a ^ b for a,b in zip(data[pos:pos+BLOCK], prev))
        prev = cipher.encrypt_block(block); out.extend(prev)
    return bytes(out)

def _cbc_decrypt(data: bytes, cipher: BlowfishCipher, iv: bytes) -> bytes:
    out = bytearray(); prev = iv
    for pos in range(0, len(data), BLOCK):
        block = data[pos:pos+BLOCK]
        plain = cipher.decrypt_block(block)
        out.extend(bytes(a ^ b for a,b in zip(plain, prev))); prev = block
    return bytes(out)

def encrypt_bytes(data: bytes, key: bytes, iv: bytes) -> bytes:
    if len(iv) != BLOCK: raise ValueError("IV must contain 8 bytes")
    cipher = BlowfishCipher(key)
    ciphertext = _cbc_encrypt(_pad(data), cipher, iv)
    tag = blowfish_hash128(key + iv + ciphertext)
    return MAGIC + iv + tag + ciphertext

def decrypt_bytes(package: bytes, key: bytes) -> bytes:
    if len(package) < 4 + BLOCK + 16 + BLOCK or package[:4] != MAGIC:
        raise ValueError("invalid encrypted file")
    iv = package[4:12]; tag = package[12:28]; ciphertext = package[28:]
    if len(ciphertext) % BLOCK: raise ValueError("invalid ciphertext length")
    expected = blowfish_hash128(key + iv + ciphertext)
    if expected != tag: raise ValueError("integrity check failed")
    return _unpad(_cbc_decrypt(ciphertext, BlowfishCipher(key), iv))

def encrypt_file(source: str | Path, target: str | Path, key: bytes, iv: bytes) -> None:
    Path(target).write_bytes(encrypt_bytes(Path(source).read_bytes(), key, iv))

def decrypt_file(source: str | Path, target: str | Path, key: bytes) -> None:
    Path(target).write_bytes(decrypt_bytes(Path(source).read_bytes(), key))
