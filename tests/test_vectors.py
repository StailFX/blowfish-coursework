import unittest

from blowfish_cipher import BlowfishCipher
from file_crypto import _cbc_encrypt
from vectors import ECB, KEY_CIPHER, KEY_PLAIN, KEY_STREAM

h = bytes.fromhex


class FullVectorTests(unittest.TestCase):
    def test_ecb_vectors_both_directions(self):
        for key, plain, expected in ECB:
            with self.subTest(key=key, plain=plain):
                cipher = BlowfishCipher(h(key))
                self.assertEqual(cipher.encrypt_block(h(plain)), h(expected))
                self.assertEqual(cipher.decrypt_block(h(expected)), h(plain))

    def test_key_lengths_32_to_192_bits(self):
        for length, expected in enumerate(KEY_CIPHER, 1):
            if length >= 4:  # минимальная длина ключа - 32 бита
                with self.subTest(length=length):
                    cipher = BlowfishCipher(h(KEY_STREAM)[:length])
                    self.assertEqual(cipher.encrypt_block(h(KEY_PLAIN)), h(expected))

    def test_cbc_vector(self):
        cipher = BlowfishCipher(h("0123456789ABCDEFF0E1D2C3B4A59687"))
        data = b"7654321 Now is the time for \0".ljust(32, b"\0")
        expected = "6B77B4D63006DEE605B156E27403979358DEB9E7154616D959F1652BD5FF92CC"
        self.assertEqual(_cbc_encrypt(data, cipher, h("FEDCBA9876543210")), h(expected))


if __name__ == "__main__":
    unittest.main()
