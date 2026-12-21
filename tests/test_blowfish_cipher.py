import unittest

from blowfish_cipher import BlowfishCipher


class BlowfishCipherTests(unittest.TestCase):
    """Official vectors catch broken rounds, byte order, and key expansion."""

    def test_official_vectors_encrypt(self):
        vectors = (
            ("0000000000000000", "0000000000000000", "4EF997456198DD78"),
            ("FFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "51866FD5B85ECB8A"),
            ("3000000000000000", "1000000000000001", "7D856F9A613063F2"),
            ("1111111111111111", "1111111111111111", "2466DD878B963C9D"),
            ("0123456789ABCDEF", "1111111111111111", "61F9C3802281B096"),
            ("1111111111111111", "0123456789ABCDEF", "7D0CC630AFDA1EC7"),
            ("0000000000000000", "FFFFFFFFFFFFFFFF", "014933E0CDAFF6E4"),
            ("FFFFFFFFFFFFFFFF", "0000000000000000", "F21E9A77B71C49BC"),
        )
        for key_hex, plaintext_hex, ciphertext_hex in vectors:
            with self.subTest(key=key_hex, plaintext=plaintext_hex):
                cipher = BlowfishCipher(bytes.fromhex(key_hex))
                actual = cipher.encrypt_block(bytes.fromhex(plaintext_hex))
                self.assertEqual(actual.hex().upper(), ciphertext_hex)

    def test_decrypt_reverses_encrypt(self):
        cipher = BlowfishCipher(b"educational-key")
        plaintext = b"12345678"
        self.assertEqual(cipher.decrypt_block(cipher.encrypt_block(plaintext)), plaintext)

    def test_rejects_key_shorter_than_four_bytes(self):
        with self.assertRaisesRegex(ValueError, "4 to 56 bytes"):
            BlowfishCipher(b"abc")

    def test_rejects_key_longer_than_fifty_six_bytes(self):
        with self.assertRaisesRegex(ValueError, "4 to 56 bytes"):
            BlowfishCipher(b"x" * 57)

    def test_rejects_non_block_input(self):
        cipher = BlowfishCipher(b"valid-key")
        with self.assertRaisesRegex(ValueError, "exactly 8 bytes"):
            cipher.encrypt_block(b"short")


if __name__ == "__main__":
    unittest.main()
