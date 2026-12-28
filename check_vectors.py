"""Független ellenőrzés a Rust könyvtáraktól: saját secp256k1 aritmetika."""
import hashlib
P = 2**256 - 2**32 - 977
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
x, y = G
assert (y*y - x*x*x - 7) % P == 0
sha = lambda b: hashlib.sha256(b).digest()
h160 = lambda b: hashlib.new("ripemd160", sha(b)).digest()
def b58check(b):
    b += sha(sha(b))[:4]
    n, s = int.from_bytes(b, "big"), ""
    while n:
        n, r = divmod(n, 58)
        s = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    rx = (m * m - a[0] - b[0]) % P
    return rx, (m * (a[0] - rx) - a[1]) % P

def mul(k, pt):
    r = None
    while k:
        if k & 1: r = add(r, pt)
        pt = add(pt, pt)
        k >>= 1
    return r

def hashes(k):
    x, y = mul(k, G)
    X, Y = x.to_bytes(32, "big"), y.to_bytes(32, "big")
    return h160(bytes([2 + (y & 1)]) + X), h160(b"\x04" + X + Y)

assert mul(N, G) is None
# Determinisztikus tesztkulcsok: szélső értékek és 200 álvéletlen kulcs.
keys = [1, 2, 3, N - 2, N - 1]
keys += [int.from_bytes(sha(b"ltc-pqm-test-%d" % i), "big") % (N - 1) + 1 for i in range(200)]
with open("tests/vectors.txt", "w") as f:
    for k in keys:
        c, u = hashes(k)
        f.write(f"{k:064x} {c.hex()} {u.hex()}\n")
c, u = hashes(1)
print("compressed  ", c.hex())
print("uncompressed", u.hex())
print("LTC address ", b58check(b"\x30" + c))
print("vectors     ", len(keys))
