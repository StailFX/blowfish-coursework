import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from blowfish_cipher import BlowfishCipher
from blowfish_hash128 import _pad
from file_crypto import decrypt_bytes, decrypt_file, encrypt_bytes, encrypt_file
from integrity import davies_meyer, tag_for


class IntegrityTests(unittest.TestCase):
    key = bytes(range(32))

    def test_one_iteration(self):
        message = b"abc"
        block = bytes.fromhex("61626380" + "00" * 11 + "18")
        self.assertEqual(_pad(message), block)
        self.assertEqual(
            davies_meyer(message), BlowfishCipher(block).encrypt_block(bytes(8))
        )

    def test_hmac_formula(self):
        key = self.key[:16]
        inner = davies_meyer(bytes(x ^ 0x36 for x in key) + b"abc")
        self.assertEqual(
            tag_for(key, b"abc"), davies_meyer(bytes(x ^ 0x5C for x in key) + inner)
        )

    def test_iv(self):
        a = encrypt_bytes(b"abc", self.key)
        b = encrypt_bytes(b"abc", self.key)
        self.assertNotEqual(a[4:12], b[4:12])
        self.assertEqual(decrypt_bytes(a, self.key), b"abc")

    def test_file_boundaries(self):
        with TemporaryDirectory() as tmp:
            src, enc, out = (Path(tmp) / s for s in ("input", "package", "out"))
            for size in (0, 1, 7, 8, 9, 15, 16, 17):
                with self.subTest(size=size):
                    src.write_bytes(bytes(range(size)))
                    encrypt_file(src, enc, self.key)
                    self.assertEqual(enc.stat().st_size, 20 + 8 * (size // 8 + 1))
                    decrypt_file(enc, out, self.key)
                    self.assertEqual(src.read_bytes(), out.read_bytes())

    def test_corruption_stops_before_decryption(self):
        good = encrypt_bytes(b"example!", self.key)
        with patch("file_crypto._cbc_decrypt") as decode:
            for index in (0, 4, 12, -1):
                bad = bytearray(good)
                bad[index] ^= 1
                with self.subTest(index=index), self.assertRaises(ValueError):
                    decrypt_bytes(bytes(bad), self.key)
            with self.assertRaisesRegex(ValueError, "integrity check failed"):
                decrypt_bytes(good, self.key[::-1])
            with self.assertRaises(ValueError):
                decrypt_bytes(good[:-1], self.key)
            decode.assert_not_called()

    def test_failed_check_leaves_existing_file_untouched(self):
        with TemporaryDirectory() as tmp:
            enc, out = Path(tmp) / "enc", Path(tmp) / "out"
            out.write_bytes(b"keep")
            enc.write_bytes(encrypt_bytes(b"data", self.key))
            with self.assertRaises(ValueError):
                decrypt_file(enc, out, self.key[::-1])
            self.assertEqual(out.read_bytes(), b"keep")
