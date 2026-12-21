import unittest
from file_crypto import encrypt_bytes, decrypt_bytes


class FileCryptoTests(unittest.TestCase):
    def setUp(self):
        self.key = b"file-test-key"
        self.iv = bytes.fromhex("1234567890ABCDEF")
        self.data = b"Blowfish file test\x00\x01\x02"

    def test_roundtrip(self):
        package = encrypt_bytes(self.data, self.key, self.iv)
        self.assertEqual(decrypt_bytes(package, self.key), self.data)

    def test_tampering_is_detected(self):
        package = bytearray(encrypt_bytes(self.data, self.key, self.iv))
        package[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "integrity check failed"):
            decrypt_bytes(bytes(package), self.key)


if __name__ == "__main__":
    unittest.main()
