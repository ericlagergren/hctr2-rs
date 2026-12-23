"""Rebuild vectors.txt with Python 3, pyskein and pycryptodome.

Run from this directory with python3 vectors.py > vectors.txt.
This is a test oracle only. It uses variable-time integer arithmetic.
"""

from Crypto.Hash import keccak
from skein import threefish


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def seal(key, message, ad, tag_len):
    size = len(key)
    n = size * 8
    tau = tag_len * 8
    # Feed the low byte to the normal sponge. Fold the remaining
    # one or two bits into PyCryptodome's delimited SHA-3 suffix.
    h = keccak.new(digest_bits=n, data=ad + bytes([tau % 256]))
    h._padding = (tau >> 8) | (6 << (n.bit_length() - 8))
    t = h.digest()

    def block(i):
        return i.to_bytes(size, "little")

    def cipher(k):
        return threefish(k, bytes(16)).encrypt_block

    master = cipher(key)
    e = cipher(master(block(0)))
    prime = cipher(master(block(1)))
    kh, kh_prime, mask = e(block(0)), prime(block(0)), e(block(1))
    taps = (0, 2, 5, 10 if n == 256 else 8)
    poly = 1 | sum(1 << (n - i) for i in taps)
    reciprocal = (1 << n) | sum(1 << i for i in taps)

    def dot(a, b):
        # Full carryless product, then Montgomery reduction by
        # cancelling its low n coefficients one at a time.
        product = 0
        for i in range(n):
            if a & (1 << i):
                product ^= b << i
        for i in range(n):
            if product & (1 << i):
                product ^= poly << i
        return product >> n

    def axu(k, a, m):
        header = 16 * len(a) + 2
        if len(m) % size:
            header += 1
            m = (m + b"\x01").ljust(size * (len(m) // size + 1), b"\0")
        data = block(header) + a + m
        acc = 0
        for i in range(0, len(data), size):
            acc ^= int.from_bytes(data[i:i + size], "little")
            acc = dot(acc, int.from_bytes(k, "little"))
        return block(acc)

    # Figure 8 with the explicit zero extension, including both
    # hash terms even when they cancel.
    encoded = message + bytes(tag_len)
    p0 = encoded[:size]
    if len(encoded) <= 2 * size:
        body, p = b"", encoded[size:]
    else:
        body, p = encoded[size:-tag_len], encoded[-tag_len:]
    x = xor(p0, axu(kh, t, body))
    x = xor(x, xor(axu(kh_prime, b"", p), axu(kh_prime, b"", bytes(len(p)))))
    y = e(x)
    z = xor(x, y)
    c = xor(p, prime(z)[:len(p)])
    state = int.from_bytes(xor(z, mask), "little")
    stream = bytearray()
    while len(stream) < len(body):
        stream.extend(prime(block(state)))
        state <<= 1
        if state >> n:
            state ^= reciprocal
    middle = xor(body, stream[:len(body)])
    first = xor(y, xor(axu(kh, t, middle), axu(kh_prime, b"", c)))
    return first + middle + c


def vector(size, length, ad_len, tag_len):
    key = bytes(range(size))
    message = bytes((i + 32) % 256 for i in range(length))
    ad = bytes((i + 128) % 256 for i in range(ad_len))
    print(size, length, ad_len, tag_len, seal(key, message, ad, tag_len).hex())


if __name__ == "__main__":
    for size in (32, 64):
        rate = 200 - 2 * size
        vector(size, size, 0, size)
        vector(size, size + 1, 1, size)
        vector(size, 2 * size - 18, rate - 2, 17)
        vector(size, 2 * size - 17, rate - 1, 17)
        vector(size, 2 * size - 16, rate, 17)
        vector(size, 2 * size, rate + 1, 16)
        vector(size, 3 * size + 1, 2 * rate - 1, size)
