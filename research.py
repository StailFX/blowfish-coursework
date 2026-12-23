"""Тест-векторы, лавинный эффект и скорость: python research.py [vectors|avalanche|speed]."""
import random
import sys
from time import perf_counter

from blowfish_cipher import BlowfishCipher
from file_crypto import _cbc_decrypt, _cbc_encrypt
from integrity import davies_meyer
from vectors import ECB, KEY_CIPHER, KEY_PLAIN, KEY_STREAM

h = bytes.fromhex


def vectors():
    ok = 0
    for k, p, c in ECB:
        cipher = BlowfishCipher(h(k))
        ok += cipher.encrypt_block(h(p)) == h(c) and cipher.decrypt_block(h(c)) == h(p)
    print(f"ECB-векторы (ключ 64 бита): {ok} из {len(ECB)}")
    tests = [(n, c) for n, c in enumerate(KEY_CIPHER, 1) if n >= 4]
    ok = sum(BlowfishCipher(h(KEY_STREAM)[:n]).encrypt_block(h(KEY_PLAIN)) == h(c) for n, c in tests)
    print(f"Ключи длиной 32..192 бита:  {ok} из {len(tests)}")
    print("\nКлюч / открытый текст / ожидалось / получено:")
    for i in (0, 1, 4, 7, 33):
        k, p, c = ECB[i]
        print(k, p, c, BlowfishCipher(h(k)).encrypt_block(h(p)).hex().upper())


def flip(data, bit):
    """Инвертирует бит номер bit (0 - старший бит первого байта)."""
    out = bytearray(data)
    out[bit // 8] ^= 0x80 >> (bit % 8)
    return bytes(out)


def distance(a, b):
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def encrypt(key, block):
    return BlowfishCipher(key).encrypt_block(block)


def avalanche():
    key = bytes(range(32))
    block = h("0001020304050607")
    base = encrypt(key, block)
    for title, bits in (("открытого текста", (0, 1, 15, 31, 32, 50, 63)),
                        ("ключа", (0, 1, 63, 64, 127, 128, 255))):
        print(f"Изменение 1 бита {title}:")
        for bit in bits:
            other = encrypt(key, flip(block, bit)) if title != "ключа" else encrypt(flip(key, bit), block)
            d = distance(base, other)
            print(f"  бит {bit:3}: {d:2} из 64  ({d / 64:.1%})")
    rnd = random.Random(97)
    def rand(n):
        return bytes(rnd.getrandbits(8) for _ in range(n))
    print("\n1000 случайных опытов: среднее бит / % / мин / макс")
    for name in ("текст", "ключ "):
        res = []
        for _ in range(1000):
            k, p = rand(32), rand(8)
            if name == "текст":
                other = encrypt(k, flip(p, rnd.randrange(64)))
            else:
                other = encrypt(flip(k, rnd.randrange(256)), p)
            res.append(distance(encrypt(k, p), other))
        m = sum(res) / len(res)
        print(f"  {name}: {m:.2f} / {m / 64:.2%} / {min(res)} / {max(res)}")
    res = []
    for _ in range(200):
        msg = rand(40)
        res.append(distance(davies_meyer(msg), davies_meyer(flip(msg, rnd.randrange(320)))))
    m = sum(res) / len(res)
    print(f"  хеш  : {m:.2f} / {m / 64:.2%} / {min(res)} / {max(res)}")


def speed():
    key, iv, data = bytes(range(16)), bytes(8), bytes(64 * 1024)
    t = perf_counter()
    for _ in range(100):
        cipher = BlowfishCipher(key)
    print(f"развёртка ключа: {(perf_counter() - t) * 10:.2f} мс")
    t = perf_counter()
    encrypted = _cbc_encrypt(data, cipher, iv)
    print(f"CBC шифрование 64 КБ: {perf_counter() - t:.2f} с")
    t = perf_counter()
    _cbc_decrypt(encrypted, cipher, iv)
    print(f"CBC расшифрование 64 КБ: {perf_counter() - t:.2f} с")
    t = perf_counter()
    davies_meyer(data[:8192])
    print(f"хеш Дэвиса - Мейера 8 КБ: {perf_counter() - t:.2f} с")


if __name__ == "__main__":
    funcs = {"vectors": vectors, "avalanche": avalanche, "speed": speed}
    for name in sys.argv[1:] or funcs:
        if name not in funcs:
            sys.exit(__doc__)
        funcs[name]()
