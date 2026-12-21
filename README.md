# Blowfish coursework draft

The project contains a dependency-free Python implementation of Blowfish and an
educational 128-bit hash construction built on top of it.

Files:

- `blowfish_cipher.py` implements the 64-bit Blowfish block cipher.
- `blowfish_constants.py` contains the initial P-array and S-boxes.
- `blowfish_hash128.py` implements the coursework hash construction.
- `tests/` contains official Blowfish vectors and property tests for the hash.
- `tools/generate_constants.py` recreates the constants file from Bruce
  Schneier's published table.

Run all tests from this directory:

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

Minimal encryption example:

```python
from blowfish_cipher import BlowfishCipher

cipher = BlowfishCipher(b"example-key")
ciphertext = cipher.encrypt_block(b"OpenAI!!")
plaintext = cipher.decrypt_block(ciphertext)
```

Hash example:

```python
from blowfish_hash128 import blowfish_hash128

digest = blowfish_hash128("Криптография".encode("utf-8"))
print(digest.hex())
```

The hash function is an original educational construction. It has not been
standardized or independently cryptanalyzed, so it must not be used to protect
passwords, files, network traffic, signatures, or other real data.
