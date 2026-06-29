"""
Pure-Python SM3-256 hash (GB/T 32905-2016), bit-length aware.

Mirrors the ``sm3_bit`` implementation in
``NAIBI_SUITE/.../auxfunc.c`` and ``drng.c`` exactly so that the
Python NAIBI implementation can interoperate with the C reference KATs.
"""

from __future__ import annotations
from typing import Tuple

# ── Constants ──────────────────────────────────────────────────────
IV: Tuple[int, ...] = (
    0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
    0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
)
_T0 = 0x79CC4519
_T1 = 0x7A879D8A

# ── Bit ops on 32-bit unsigned ─────────────────────────────────────
def _rotl32(x: int, n: int) -> int:
    n &= 31
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

def _P0(x: int) -> int:
    return (x ^ _rotl32(x, 9) ^ _rotl32(x, 17)) & 0xFFFFFFFF

def _P1(x: int) -> int:
    return (x ^ _rotl32(x, 15) ^ _rotl32(x, 23)) & 0xFFFFFFFF

def _FF1(x, y, z): return (x ^ y ^ z) & 0xFFFFFFFF
def _FF2(x, y, z): return ((x & y) | (x & z) | (y & z)) & 0xFFFFFFFF
def _GG1(x, y, z): return (x ^ y ^ z) & 0xFFFFFFFF
def _GG2(x, y, z): return (((y ^ z) & x) ^ z) & 0xFFFFFFFF

# ── Round function on a single 512-bit block ───────────────────────
def _compress(state: Tuple[int, ...], block: bytes) -> Tuple[int, ...]:
    W = [0] * 68
    for i in range(16):
        W[i] = int.from_bytes(block[i * 4:(i + 1) * 4], "big")
    for i in range(16, 68):
        W[i] = (_P1(W[i - 16] ^ W[i - 9] ^ _rotl32(W[i - 3], 15))
                ^ _rotl32(W[i - 13], 7) ^ W[i - 6]) & 0xFFFFFFFF
    Wp = [(W[i] ^ W[i + 4]) & 0xFFFFFFFF for i in range(64)]

    A, B, C, D, E, F, G, H = state
    for j in range(64):
        T = _T0 if j < 16 else _T1
        SS1 = _rotl32((_rotl32(A, 12) + E + _rotl32(T, j)) & 0xFFFFFFFF, 7)
        SS2 = SS1 ^ _rotl32(A, 12)
        if j < 16:
            TT1 = (_FF1(A, B, C) + D + SS2 + Wp[j]) & 0xFFFFFFFF
            TT2 = (_GG1(E, F, G) + H + SS1 + W[j]) & 0xFFFFFFFF
        else:
            TT1 = (_FF2(A, B, C) + D + SS2 + Wp[j]) & 0xFFFFFFFF
            TT2 = (_GG2(E, F, G) + H + SS1 + W[j]) & 0xFFFFFFFF
        D = C
        C = _rotl32(B, 9)
        B = A
        A = TT1
        H = G
        G = _rotl32(F, 19)
        F = E
        E = _P0(TT2)

    return tuple((s ^ x) & 0xFFFFFFFF
                 for s, x in zip(state, (A, B, C, D, E, F, G, H)))


# ── Public API: bit-length and byte-aligned variants ───────────────
def sm3_bit(msg: bytes, msg_bit_len: int) -> bytes:
    """SM3-256 of the first ``msg_bit_len`` bits of ``msg`` (big-endian bit
    order within bytes), matching ``sm3_bit`` in auxfunc.c / drng.c."""
    block_num = msg_bit_len // 512
    remain = msg_bit_len & 0x1FF

    state = IV
    for k in range(block_num):
        state = _compress(state, msg[k * 64:(k + 1) * 64])

    block = bytearray(64)
    nbytes_remain = (remain + 7) >> 3
    if nbytes_remain:
        block[:nbytes_remain] = msg[block_num * 64:block_num * 64 + nbytes_remain]

    # Mask any trailing bits beyond ``remain`` and append a single '1' bit.
    block[remain >> 3] &= (0xFF00 >> (remain & 7)) & 0xFF
    block[remain >> 3] |= 1 << (7 - (remain & 7))

    if remain > 512 - 65:
        # Not enough room for the 64-bit length: finalise this block first.
        state = _compress(state, bytes(block))
        block = bytearray(64)

    # 64-bit big-endian message length, in bits.
    block[56:64] = msg_bit_len.to_bytes(8, "big")
    state = _compress(state, bytes(block))

    out = bytearray(32)
    for i, s in enumerate(state):
        out[i * 4:(i + 1) * 4] = s.to_bytes(4, "big")
    return bytes(out)


def sm3(msg: bytes) -> bytes:
    """SM3-256 over a byte-aligned message."""
    return sm3_bit(msg, len(msg) * 8)


# ── Self-test against published test vectors ───────────────────────
def _selftest() -> None:
    # GB/T 32905-2016 Annex A test vectors
    a = sm3(b"abc").hex()
    assert a == "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0", a
    b = sm3(b"abcd" * 16).hex()
    assert b == "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732", b
    # Empty string
    e = sm3(b"").hex()
    assert e == "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b", e
    print("sm3.py self-test OK")


if __name__ == "__main__":
    _selftest()
