"""Pure-Python RFC 8032 Ed25519 implementation (zero external dependencies).

Implements Ed25519 key derivation, deterministic signing, and strict canonical
signature verification per RFC 8032 Section 5.1, using extended twisted Edwards
coordinates for fast (~1-2 ms) scalar multiplication in Python 3.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

# Field prime p = 2^255 - 19 and group order L
P = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
K = (2 * D) % P
I = pow(2, (P - 1) // 4, P)  # sqrt(-1) mod p

# Base point B in extended coordinates (X, Y, Z, T) with X*Y = Z*T
BY = (4 * pow(5, P - 2, P)) % P


def _recover_x(y: int, sign: int) -> int | None:
    if y >= P:
        return None
    x2 = ((y * y - 1) * pow(D * y * y + 1, P - 2, P)) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = (x * I) % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


BX = _recover_x(BY, 0)
assert BX is not None
BASE = (BX, BY, 1, (BX * BY) % P)
IDENTITY = (0, 1, 1, 0)

Point = tuple[int, int, int, int]


def _point_add(p1: Point, p2: Point) -> Point:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (t1 * K * t2) % P
    d = (z1 * 2 * z2) % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _point_double(p: Point) -> Point:
    x1, y1, z1, _ = p
    a = (x1 * x1) % P
    b = (y1 * y1) % P
    c = (2 * z1 * z1) % P
    h = (a + b) % P
    e = (h - ((x1 + y1) * (x1 + y1))) % P
    g = (a - b) % P
    f = (c + g) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _scalar_mult(s: int, p: Point) -> Point:
    res = IDENTITY
    addend = p
    while s > 0:
        if s & 1:
            res = _point_add(res, addend)
        addend = _point_double(addend)
        s >>= 1
    return res


# Precompute 256 doublings of BASE for fast base-point multiplication
_BASE_POWERS: list[Point] = []
_cur = BASE
for _ in range(256):
    _BASE_POWERS.append(_cur)
    _cur = _point_double(_cur)


def _scalar_mult_base(s: int) -> Point:
    s %= L
    res = IDENTITY
    i = 0
    while s > 0:
        if s & 1:
            res = _point_add(res, _BASE_POWERS[i])
        s >>= 1
        i += 1
    return res


def _encode_point(p: Point) -> bytes:
    x, y, z, _ = p
    zi = pow(z, P - 2, P)
    x = (x * zi) % P
    y = (y * zi) % P
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _decode_point(b: bytes) -> Point | None:
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % P)


def _point_equal(p1: Point, p2: Point) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def _clamp_scalar(h_low: bytes) -> int:
    arr = bytearray(h_low)
    arr[0] &= 248
    arr[31] &= 127
    arr[31] |= 64
    return int.from_bytes(arr, "little")


@dataclass(frozen=True)
class Ed25519KeyPair:
    """RFC 8032 Ed25519 key pair backed by a 32-byte seed."""

    seed: bytes
    public_key: bytes

    @classmethod
    def from_seed(cls, seed: bytes) -> "Ed25519KeyPair":
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        h = hashlib.sha512(seed).digest()
        a = _clamp_scalar(h[:32])
        pub = _encode_point(_scalar_mult_base(a))
        return cls(seed=seed, public_key=pub)

    @classmethod
    def generate(cls) -> "Ed25519KeyPair":
        return cls.from_seed(os.urandom(32))

    @classmethod
    def deterministic(cls, label: str) -> "Ed25519KeyPair":
        """Derive a reproducible testbed key from a domain label."""
        seed = hashlib.sha256(f"mtc09-testbed-ed25519:{label}".encode()).digest()
        return cls.from_seed(seed)

    def sign(self, message: bytes) -> bytes:
        h = hashlib.sha512(self.seed).digest()
        a = _clamp_scalar(h[:32])
        prefix = h[32:]
        r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
        r_enc = _encode_point(_scalar_mult_base(r))
        k = (
            int.from_bytes(
                hashlib.sha512(r_enc + self.public_key + message).digest(), "little"
            )
            % L
        )
        s = (r + k * a) % L
        return r_enc + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_pt = _decode_point(public_key)
    r_pt = _decode_point(signature[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    k = (
        int.from_bytes(
            hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
        )
        % L
    )
    lhs = _scalar_mult_base(s)
    rhs = _point_add(r_pt, _scalar_mult(k, a_pt))
    return _point_equal(lhs, rhs)
