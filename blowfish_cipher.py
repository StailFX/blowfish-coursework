from __future__ import annotations

from blowfish_constants import P_INIT, S0_INIT, S1_INIT, S2_INIT, S3_INIT

MASK32 = 0xFFFFFFFF


class BlowfishCipher:
    """Blowfish with a 64-bit block and a 32-to-448-bit key."""

    block_size = 8

    def __init__(self, key: bytes):
        if not isinstance(key, bytes):
            raise TypeError("key must be bytes")
        if not 4 <= len(key) <= 56:
            raise ValueError("Blowfish key must contain 4 to 56 bytes")
 
        self.p = list(P_INIT)
        self.s = [list(S0_INIT), list(S1_INIT), list(S2_INIT), list(S3_INIT)]
        self._expand_key(key)

    def _f(self, value: int) -> int:
        a = (value >> 24) & 0xFF
        b = (value >> 16) & 0xFF
        c = (value >> 8) & 0xFF
        d = value & 0xFF
        result = (self.s[0][a] + self.s[1][b]) & MASK32
        result ^= self.s[2][c]
        return (result + self.s[3][d]) & MASK32

    def _crypt_words(
        self, left: int, right: int, p_array: list[int]
    ) -> tuple[int, int]:
        for round_index in range(16):
            left ^= p_array[round_index]
            right ^= self._f(left)
            left, right = right, left
        left, right = right, left
        right ^= p_array[16]
        left ^= p_array[17]
        return left & MASK32, right & MASK32

    def _expand_key(self, key: bytes) -> None:
        key_index = 0
        for p_index in range(18):
            word = 0
            for _ in range(4):
                word = (word << 8) | key[key_index]
                key_index = (key_index + 1) % len(key)
            self.p[p_index] ^= word

        left = right = 0
        for index in range(0, 18, 2):
            left, right = self._crypt_words(left, right, self.p)
            self.p[index] = left
            self.p[index + 1] = right

        for box in self.s:
            for index in range(0, 256, 2):
                left, right = self._crypt_words(left, right, self.p)
                box[index] = left
                box[index + 1] = right

    @staticmethod
    def _split_block(block: bytes) -> tuple[int, int]:
        if not isinstance(block, bytes):
            raise TypeError("block must be bytes")
        if len(block) != 8:
            raise ValueError("Blowfish block must contain exactly 8 bytes")
        return int.from_bytes(block[:4], "big"), int.from_bytes(block[4:], "big")

    @staticmethod
    def _join_block(left: int, right: int) -> bytes:
        return left.to_bytes(4, "big") + right.to_bytes(4, "big")

    def encrypt_block(self, block: bytes) -> bytes:
        left, right = self._split_block(block)
        left, right = self._crypt_words(left, right, self.p)
        return self._join_block(left, right)

    def decrypt_block(self, block: bytes) -> bytes:
        left, right = self._split_block(block)
        left, right = self._crypt_words(left, right, list(reversed(self.p)))
        return self._join_block(left, right)
