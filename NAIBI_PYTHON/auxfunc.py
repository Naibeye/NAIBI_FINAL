"""
Python port of ``auxfunc.c`` (NAIBI submission auxiliary primitives).

Exposes:

    sm3hash(digest_len_bits, msg, msg_bit_len) -> bytes
    pseudohash(digest_len_bits, msg, msg_bit_len) -> bytes      # 512 / 768 / 1024
    pseudoXOF(output_len_bits, msg, msg_bit_len) -> bytes
    hmac_sm3(msg, msg_bit_len, key, key_bit_len) -> bytes       # 32 bytes

The bit-level interfaces match the C reference byte-for-byte so that
KATs produced by the C and Python codes coincide.
"""

from __future__ import annotations

# Works whether imported as a package member or as a top-level module.
try:
    from .sm3 import sm3_bit
except ImportError:                        # pragma: no cover
    from sm3 import sm3_bit                # type: ignore


# ── auxfunc.c: hard-coded 64-byte HMAC key ─────────────────────────
# key = SM3(UTF-8("3.14159265358979")) || SM3(UTF-8("2.71828182845904"))
_HMAC_KEY = bytes((
    0x53, 0x07, 0xf6, 0xd5, 0xeb, 0x6a, 0x3c, 0xed,
    0x3d, 0x24, 0xc5, 0x3c, 0xc9, 0xc8, 0x2c, 0xce,
    0x2f, 0x89, 0x36, 0x39, 0x70, 0x23, 0xf0, 0x69,
    0x5c, 0x26, 0xc8, 0x0c, 0x1a, 0xb1, 0x82, 0xa7,
    0x1d, 0xb0, 0x2b, 0xa9, 0x2f, 0x54, 0x40, 0x18,
    0x11, 0x5a, 0x96, 0xe7, 0x19, 0x66, 0x2c, 0xa3,
    0x2b, 0x7c, 0x7e, 0xfc, 0x0a, 0x6d, 0x24, 0x82,
    0x15, 0x07, 0x66, 0xba, 0x6f, 0x65, 0x5b, 0x8e,
))
_HMAC_KEY_BIT_LEN = len(_HMAC_KEY) * 8         # 512


_L1 = 512                                       # HMAC inner-block bit length
_L2 = 256                                       # SM3 output bit length


def _normalize(buf: bytearray, total_bits: int) -> None:
    """Zero the low (8 - total_bits%8) bits of the last partial byte."""
    rem = total_bits % 8
    if rem:
        buf[total_bits // 8] &= ~((1 << (8 - rem)) - 1) & 0xFF


# ── HMAC-SM3 (GB/T 15852.2-2024, also used internally by pseudohash) ─
def hmac_sm3(msg: bytes, msg_bit_len: int,
             key: bytes = _HMAC_KEY, key_bit_len: int = _HMAC_KEY_BIT_LEN) -> bytes:
    """HMAC-SM3, returning a 32-byte tag. ``key`` must already be ≤ L1 bits."""
    K = bytearray(_L1 // 8)
    K[:key_bit_len // 8] = key[:key_bit_len // 8]
    K1 = bytes(b ^ 0x36 for b in K)
    K2 = bytes(b ^ 0x5C for b in K)

    # Inner hash: SM3( K1 || msg )
    inner = K1 + msg[:(msg_bit_len + 7) // 8]
    H1 = sm3_bit(inner, _L1 + msg_bit_len)

    # Outer hash: SM3( K2 || H1 )
    outer = K2 + H1
    return sm3_bit(outer, _L1 + _L2)


# ── sm3hash: GB/T 32905-2016 SM3-256 only ──────────────────────────
def sm3hash(digest_len_bits: int, msg: bytes, msg_bit_len: int) -> bytes:
    if digest_len_bits != 256:
        raise ValueError("sm3hash only supports digest_len_bits == 256")
    return sm3_bit(msg, msg_bit_len)


# ── pseudohash: 512 / 768 / 1024-bit composite hash ────────────────
def _append_prefix(msg: bytes, msg_bit_len: int, prefix_byte: int) -> bytes:
    """Append the 2-byte sequence (prefix_byte, 0x00) at bit offset
    ``msg_bit_len`` (matching the C ``cascade_msg_0X00`` construction)."""
    nbytes = (msg_bit_len + 7) // 8
    buf = bytearray(nbytes + 2)
    buf[:nbytes] = msg[:nbytes]
    rem = msg_bit_len % 8
    if rem == 0:
        buf[nbytes]     = prefix_byte
        buf[nbytes + 1] = 0x00
    else:
        # Mirror the byte-shift logic of the C code exactly.
        _normalize(buf, msg_bit_len)
        last = nbytes - 1
        buf[last]     ^= (prefix_byte >> rem) & 0xFF
        buf[last + 1]  = (prefix_byte << (8 - rem)) & 0xFF
        buf[last + 2]  = 0x00
    return bytes(buf)


def _pseudohash_512(msg: bytes, msg_bit_len: int) -> bytes:
    # k1 := HMAC(0x02 0x00 || msg)
    pre = bytes((0x02, 0x00)) + msg[:(msg_bit_len + 7) // 8]
    k1 = hmac_sm3(pre, 16 + msg_bit_len)
    # h1 := SM3( msg || 0x02 0x00 )
    cm  = _append_prefix(msg, msg_bit_len, 0x02)
    h1  = sm3_bit(cm, 16 + msg_bit_len)
    # h2 := SM3( k1 || h1 )
    h2  = sm3_bit(k1 + h1, 512)
    return h1 + h2                                    # 64 bytes


def _pseudohash_768(msg: bytes, msg_bit_len: int) -> bytes:
    pre = bytes((0x03, 0x00)) + msg[:(msg_bit_len + 7) // 8]
    k1  = hmac_sm3(pre, 16 + msg_bit_len)
    cm  = _append_prefix(msg, msg_bit_len, 0x03)
    h1  = sm3_bit(cm, 16 + msg_bit_len)
    k2  = hmac_sm3(h1, 256)
    h2  = sm3_bit(k1 + h1, 512)
    h3  = sm3_bit(h2 + k2, 512)
    return h1 + h2 + h3                               # 96 bytes


def _pseudohash_1024(msg: bytes, msg_bit_len: int) -> bytes:
    pre = bytes((0x04, 0x00)) + msg[:(msg_bit_len + 7) // 8]
    k1  = hmac_sm3(pre, 16 + msg_bit_len)
    cm  = _append_prefix(msg, msg_bit_len, 0x04)
    h1  = sm3_bit(cm, 16 + msg_bit_len)
    k2  = hmac_sm3(h1, 256)
    h2  = sm3_bit(k1 + h1, 512)
    k3  = hmac_sm3(h2, 256)
    h3  = sm3_bit(h2 + k2, 512)
    k4  = hmac_sm3(h3, 256)
    h4  = sm3_bit(k3 + h3 + k4, 768)
    return h1 + h2 + h3 + h4                          # 128 bytes


def pseudohash(digest_len_bits: int, msg: bytes, msg_bit_len: int) -> bytes:
    if digest_len_bits == 512:
        return _pseudohash_512(msg, msg_bit_len)
    if digest_len_bits == 768:
        return _pseudohash_768(msg, msg_bit_len)
    if digest_len_bits == 1024:
        return _pseudohash_1024(msg, msg_bit_len)
    raise ValueError("pseudohash supports only 512 / 768 / 1024 output bits")


# ── pseudoXOF: KDF-SM3 (GB/T 32918.4-2016 §5.4.3) ──────────────────
def pseudoXOF(output_len_bits: int, msg: bytes, msg_bit_len: int) -> bytes:
    """SM3-based KDF: emits ceil(output_len_bits/256) blocks of
    SM3( msg || ct ) with ct a 32-bit big-endian counter starting at 1."""
    nbytes_msg = (msg_bit_len + 7) // 8
    blocks = (output_len_bits + 255) // 256
    nbytes_out = (output_len_bits + 7) // 8
    out = bytearray(blocks * 32)
    rem = msg_bit_len % 8

    for i in range(blocks):
        ct = i + 1
        if rem == 0:
            inp = msg[:nbytes_msg] + ct.to_bytes(4, "big")
        else:
            tmp = bytearray(nbytes_msg + 4)
            tmp[:nbytes_msg] = msg[:nbytes_msg]
            _normalize(tmp, msg_bit_len)
            # Same bit-shift cascade used by the C code.
            tmp[nbytes_msg - 1] ^= (ct >> (32 - (8 - rem))) & 0xFF
            tmp[nbytes_msg]     = ((ct << (8 - rem)) & 0xFFFFFFFF) >> 24
            tmp[nbytes_msg + 1] = ((ct << (16 - rem)) & 0xFFFFFFFF) >> 24
            tmp[nbytes_msg + 2] = ((ct << (24 - rem)) & 0xFFFFFFFF) >> 24
            tmp[nbytes_msg + 3] = ((ct << (32 - rem)) & 0xFFFFFFFF) >> 24
            inp = bytes(tmp)
        digest = sm3_bit(inp, msg_bit_len + 32)
        out[i * 32:(i + 1) * 32] = digest

    out = out[:nbytes_out]
    if output_len_bits % 8:
        out_buf = bytearray(out)
        _normalize(out_buf, output_len_bits)
        out = bytes(out_buf)
    return bytes(out)


# ── Self-test ──────────────────────────────────────────────────────
def _selftest() -> None:
    # The C reference doesn't ship vectors for pseudohash / pseudoXOF, so
    # we only check consistency: the API works, byte / bit input agree on
    # byte-aligned data, output lengths match the spec.
    msg = b"NAIBI test input \x01\x02\x03"
    nb  = len(msg) * 8

    assert sm3hash(256, msg, nb) == sm3_bit(msg, nb)

    assert len(pseudohash(512,  msg, nb)) == 64
    assert len(pseudohash(768,  msg, nb)) == 96
    assert len(pseudohash(1024, msg, nb)) == 128

    assert len(pseudoXOF(  1, msg, nb)) == 1
    assert len(pseudoXOF(256, msg, nb)) == 32
    assert len(pseudoXOF(513, msg, nb)) == 65

    # Determinism / reproducibility
    assert pseudoXOF(256, msg, nb) == pseudoXOF(256, msg, nb)
    assert pseudohash(512, msg, nb) == pseudohash(512, msg, nb)

    # Cross-check pseudoXOF first block = sm3(msg || 0x00 0x00 0x00 0x01)
    first = sm3_bit(msg + b"\x00\x00\x00\x01", nb + 32)
    assert pseudoXOF(256, msg, nb) == first

    # HMAC-SM3 known property: distinct keys give distinct tags
    t1 = hmac_sm3(msg, nb)
    t2 = hmac_sm3(msg, nb, key=b"\x00" * 64, key_bit_len=512)
    assert t1 != t2
    print("auxfunc.py self-test OK")


if __name__ == "__main__":
    _selftest()
