import unittest

from blowfish_hash128 import avalanche_distance, blowfish_hash128


class BlowfishHash128Tests(unittest.TestCase):
    """Tests observable properties of the educational hash construction."""

    def test_digest_is_128_bits(self):
        self.assertEqual(len(blowfish_hash128(b"message")), 16)

    def test_digest_is_deterministic(self):
        self.assertEqual(blowfish_hash128(b"same"), blowfish_hash128(b"same"))

    def test_different_inputs_change_digest(self):
        self.assertNotEqual(blowfish_hash128(b"message"), blowfish_hash128(b"Message"))

    def test_empty_message_is_supported(self):
        self.assertEqual(len(blowfish_hash128(b"")), 16)

    def test_unicode_text_is_supported_as_utf8_bytes(self):
        text = "Криптография".encode("utf-8")
        self.assertEqual(len(blowfish_hash128(text)), 16)

    def test_avalanche_distance_counts_changed_bits(self):
        left = bytes.fromhex("00" * 16)
        right = bytes.fromhex("ff" * 16)
        self.assertEqual(avalanche_distance(left, right), 128)

    def test_avalanche_for_one_bit_message_change(self):
        first = blowfish_hash128(bytes.fromhex("00"))
        second = blowfish_hash128(bytes.fromhex("01"))
        self.assertGreaterEqual(avalanche_distance(first, second), 48)


if __name__ == "__main__":
    unittest.main()
