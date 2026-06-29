"""
Python port of ``drng.c``:  SM3-based Hash_DRBG (NIST SP 800-90A flavour).

Public API mirrors the C header:

    drng = DRNG()
    init_random_number(drng, seed_bytes)
    get_random_number(drng, out_buf, n_bits)

For convenience we also expose:

    drng = DRNG(seed=...)        # auto-instantiate
    random_bits = drng.generate_bits(n_bits)    # returns bytes
    random_bytes = drng.generate_bytes(n)       # returns bytes
"""

from __future__ import annotations
from typing import Optional

try:
    from .sm3 import sm3_bit
except ImportError:                        # pragma: no cover
    from sm3 import sm3_bit                # type: ignore


SEEDLEN = 55                              # 440 bits  (matches drng.h)
OUTLEN  = 32                              # 256 bits  SM3 output

# ── Big-number arithmetic on big-endian byte buffers ───────────────
def _inc_bn(buf: bytearray) -> None:
    """In-place buf += 1  (big-endian, mod 2^(8*len))."""
    i = len(buf) - 1
    while i >= 0:
        buf[i] = (buf[i] + 1) & 0xFF
        if buf[i] != 0:
            break
        i -= 1


def _add_bn4(BN1: bytearray, BN2: bytes, BN3: bytes, BN4: bytes) -> None:
    """BN1 += BN2 + BN3 + BN4  (mod 2^(8*len))."""
    carry = 0
    for i in range(len(BN1) - 1, -1, -1):
        s = BN1[i] + BN2[i] + BN3[i] + BN4[i] + carry
        carry = s >> 8
        BN1[i] = s & 0xFF


# ── Hash_df (SM3 variant) ──────────────────────────────────────────
def _sm3_df(seed_material: bytes, out_len_bytes: int = SEEDLEN) -> bytes:
    """The C ``SM3_df`` function: emit ``out_len_bytes`` of derived bytes.

    Per-iteration input is  counter (1B) || L (4B big-endian, in bits) || msg.
    Counter starts at 1 and increments each iteration.
    """
    n_iter = (out_len_bytes + OUTLEN - 1) // OUTLEN
    L_bytes = (8 * out_len_bytes).to_bytes(4, "big")
    out = bytearray(n_iter * OUTLEN)
    for i in range(n_iter):
        counter = (i + 1) & 0xFF
        data = bytes([counter]) + L_bytes + seed_material
        out[i * OUTLEN:(i + 1) * OUTLEN] = sm3_bit(data, len(data) * 8)
    return bytes(out[:out_len_bytes])


# ── DRNG context ───────────────────────────────────────────────────
class DRNG:
    __slots__ = ("V", "C", "reseed_counter", "_instantiated")

    def __init__(self, seed: Optional[bytes] = None):
        self.V              = bytearray(SEEDLEN)
        self.C              = bytearray(SEEDLEN)
        self.reseed_counter = bytearray(SEEDLEN)
        self._instantiated  = False
        if seed is not None:
            init_random_number(self, seed)

    # Ergonomic helpers (not in the C API) ────────────────────────────
    def generate_bits(self, n_bits: int) -> bytes:
        buf = bytearray((n_bits + 7) // 8)
        get_random_number(self, buf, n_bits)
        return bytes(buf)

    def generate_bytes(self, n: int) -> bytes:
        return self.generate_bits(n * 8)


# ── C API ──────────────────────────────────────────────────────────
def init_random_number(drng: DRNG, seed: bytes) -> int:
    """SM3_DRNG_Instantiate. Returns 0 on success."""
    # seed_material = pad seed to max(len(seed), SEEDLEN) with zeros,
    # then derive SEEDLEN bytes via SM3_df (using only the original
    # len(seed) bytes as the SM3_df input, matching the C exactly).
    sm_buf = bytearray(max(len(seed), SEEDLEN))
    sm_buf[:len(seed)] = seed
    derived = _sm3_df(bytes(sm_buf[:len(seed)]), SEEDLEN)

    drng.V[:] = derived
    drng.C[:] = _sm3_df(b"\x00" + bytes(drng.V), SEEDLEN)
    drng.reseed_counter[:] = bytes(SEEDLEN)
    _inc_bn(drng.reseed_counter)
    drng._instantiated = True
    return 0


def get_random_number(drng: DRNG, out: bytearray, n_bits: int) -> int:
    """SM3_DRNG_Generate. Writes ``ceil(n_bits/8)`` bytes into ``out``."""
    if not drng._instantiated:
        raise RuntimeError("DRNG not instantiated; call init_random_number first")

    m = (n_bits + 8 * OUTLEN - 1) // (8 * OUTLEN)
    n_bytes = (n_bits + 7) // 8
    data = bytearray(drng.V)
    remaining = n_bytes
    pos = 0
    for _ in range(m):
        w = sm3_bit(bytes(data), SEEDLEN * 8)
        chunk = min(remaining, OUTLEN)
        out[pos:pos + chunk] = w[:chunk]
        pos += chunk
        remaining -= chunk
        _inc_bn(data)

    # Mask off bits beyond ``n_bits`` in the final byte.
    excess = 8 * n_bytes - n_bits
    if n_bytes > 0 and excess:
        out[n_bytes - 1] &= (0xFF << excess) & 0xFF

    # State update: V ← V + H + C + reseed_counter
    H_in = b"\x03" + bytes(drng.V)
    h_tail = sm3_bit(H_in, len(H_in) * 8)
    H = b"\x00" * (SEEDLEN - OUTLEN) + h_tail
    _add_bn4(drng.V, H, bytes(drng.C), bytes(drng.reseed_counter))
    _inc_bn(drng.reseed_counter)
    return 0


# ── Self-test ──────────────────────────────────────────────────────
def _selftest() -> None:
    # Determinism: same seed ⇒ same output stream.
    r1 = DRNG(seed=b"NAIBI test seed 1234567890").generate_bytes(128)
    r2 = DRNG(seed=b"NAIBI test seed 1234567890").generate_bytes(128)
    assert r1 == r2
    # Different seed ⇒ different output
    r3 = DRNG(seed=b"NAIBI test seed XXXXXXXXXXXXXX").generate_bytes(128)
    assert r1 != r3
    # Stateful: two successive draws are not equal
    g = DRNG(seed=b"abc")
    a = g.generate_bytes(64)
    b = g.generate_bytes(64)
    assert a != b
    # Bit-length API: requesting 5 bits returns 1 byte with low 3 bits zero
    g = DRNG(seed=b"\x00" * 8)
    bits = g.generate_bits(5)
    assert len(bits) == 1
    assert (bits[0] & 0x07) == 0
    # Long output stays sane
    g = DRNG(seed=b"long")
    out = g.generate_bytes(1024)
    assert len(out) == 1024
    print("drng.py self-test OK")


if __name__ == "__main__":
    _selftest()
