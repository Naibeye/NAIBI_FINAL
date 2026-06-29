"""
NAIBI-compact: the one-row variant of NAIBI-DH / NAIBI-KEM.

Appendix of NAIBI_revised.tex (NAIBI_SUITE/Newcode/), revised LNCS version.

Instead of publishing the full k×k matrix t, each party publishes only
**row 0** of t:

    tau_hat_P = Compress((A · rho(s_P) + e_P)[0,:], d_t)  ∈ {0,..,2^d_t-1}^{kn}

This divides public-key and ciphertext sizes by ~k:

    |pk|    = 32 + k·n·d_t/8        (seed_A + one compressed row)
    |sk|    = kn/4 + |pk| + 64
    |ct_KEM|= k·n·d_u/8 + 32 + 32   (compact u_hat + 32-byte OTP mask c + 32-byte hint)
    hint    = N_KEY = 256 bits = 32 bytes at every level

Compared with the full scheme (k²·n-sized matrix, k²·n-bit hint), the
compact variant gives:

    NGCC-128 (k=2): |pk|=1440 B, |ct|=1472 B  (vs 2848/3104 full)
    NGCC-256 (k=2): |pk|=3104 B, |ct|=3136 B  (vs 6176/6688 full)
    NGCC-512 (k=2): |pk|=6688 B, |ct|=6720 B  (vs 13344/14368 full)

Security rests on single-sample Ring-LWE over A_alpha (sRLWE) — a more
structured assumption than plain MLWE — at the same lattice profile
(kn, q, sigma=sqrt(1/2)), hence the same NGCC levels (Remark 6.4).

All other components (keygen, PExt/PRec, FO transform, KDF) are identical
to the full scheme. This module imports core primitives from naibi.py.

Key changes vs. the earlier compact draft (matching naibi.py revised):
  1. Peikert's randomized doubling (Definition 4): b_val/c_val/rec replace
     the old 4-quarter PExt_value/PRec_value.
  2. Fresh reconciliation error e'' on every PExt (hint-emitting) side.
  3. PKE/KEM coin expansion: (s', e', e'', ebar) <- XOF(r) for exact FO.
  4. Hash suite: H=SHA3-256, G=SHA3-512, KDF=SHAKE-256 (via naibi.py).

DO NOT use in production: reference / educational only, no constant-time
guarantees.
"""

from __future__ import annotations

import hmac as _hmac
from typing import List, Optional, Tuple

try:
    from . import naibi as _n
except ImportError:
    import naibi_full as _n

# ── Public type aliases ───────────────────────────────────────────
Poly  = _n.Poly
Mat   = _n.Mat
Setup = _n.Setup

# ── Number of key/hint bits per compact session (fixed) ──────────
N_KEY: int = 256   # 32 bytes; derived from one row with kn >= 768 > 256


# ═════════════════════════════════════════════════════════════════
# Row-level helpers
# ═════════════════════════════════════════════════════════════════

def compress_row(row: List[Poly], d: int, q: int) -> List[int]:
    """Compress a 1×k row of polys to a flat list of k·n d-bit integers."""
    out: List[int] = []
    for poly in row:
        for c in poly:
            out.append(_n.compress(c, d, q))
    return out


def decompress_row(coeffs: List[int], d: int, q: int, n: int, k: int) -> List[Poly]:
    """Inverse of compress_row: returns a list of k polys (1×k row)."""
    result: List[Poly] = []
    for i in range(k):
        poly = [_n.decompress(coeffs[i * n + j], d, q) for j in range(n)]
        result.append(poly)
    return result


# Generic k×k error matrix E ∈ R_q^{k×k} (e ← χ^{k×k}, no ρ-wrap), as specified
# by Algorithm KeyGen (t = A·ρ(s) + e).  Shared with the full scheme.
sample_error_matrix = _n.sample_error_matrix


def row_mul_rho(tau_row: List[Poly], s_polys: List[Poly], q: int) -> List[Poly]:
    """
    Compact DH product: tau_row (1×k row) × rho(s_polys) (k×k matrix).

    result[j] = sum_{l=0}^{k-1} tau_row[l] * rho(s)[l][j]

    Returns a 1×k list of polys.  This is the core operation of every
    compact scheme — the row-0 analogue of the full mat_mul call.
    """
    k = len(tau_row)
    rho_s = _n.rho_k(s_polys, q)
    result: List[Poly] = []
    for j in range(k):
        acc = _n.poly_mul(tau_row[0], rho_s[0][j], q)
        for l in range(1, k):
            acc = _n.poly_add(acc, _n.poly_mul(tau_row[l], rho_s[l][j], q), q)
        result.append(acc)
    return result


# ═════════════════════════════════════════════════════════════════
# Compact Peikert reconciliation  (N_KEY = 256 coefficients)
# Revised: randomized doubling (Definition 4, NAIBI_revised.tex)
# ═════════════════════════════════════════════════════════════════

def _poly_is_invertible_Rq(f: List[int], n: int, q: int) -> bool:
    """True iff f is invertible in Z_q[x]/(x^n+1).  q must be prime."""
    def pdeg(p: list) -> int:
        for i in range(len(p) - 1, -1, -1):
            if p[i] % q:
                return i
        return -1

    def pmod(a: list, b: list) -> list:
        a = [x % q for x in a]
        da = pdeg(a)
        db = pdeg(b)
        lc_inv = pow(b[db], q - 2, q)
        while da >= db:
            c = a[da] * lc_inv % q
            for j in range(db + 1):
                a[da - db + j] = (a[da - db + j] - c * b[j]) % q
            da = pdeg(a)
        return a[:da + 1] if da >= 0 else [0]

    xn1 = [0] * (n + 1)
    xn1[0] = 1
    xn1[n] = 1
    a_g: list = xn1
    b_g: list = [x % q for x in f]
    while pdeg(b_g) >= 0:
        a_g, b_g = b_g, pmod(a_g, b_g)
    return pdeg(a_g) == 0


def _is_invertible_A_alpha(s_polys: List[Poly], q: int,
                            alpha: int = _n.ALPHA) -> bool:
    """True iff s is invertible in A_alpha = R_q[y]/(y^k - alpha).

    For k=2: N(s) = s[0]^2 - alpha*s[1]^2 must be invertible in R_q.
    Probability of non-invertibility ≤ n/q^k (≈ 2^{-20} for NGCC-128).
    """
    k = len(s_polys)
    if k != 2:
        return True  # only implemented for k=2
    n = len(s_polys[0])
    norm = _n.poly_sub(
        _n.poly_mul(s_polys[0], s_polys[0], q),
        _n.poly_scal(_n.poly_mul(s_polys[1], s_polys[1], q), alpha, q),
        q,
    )
    return _poly_is_invertible_Rq(norm, n, q)


def _sample_ebar_flat(seed: bytes, nonce: int, count: int) -> List[int]:
    """Sample `count` doubling bits ebar ∈ {-1,0,1} from XOF(seed || nonce).
    Uses 2 bits per sample: ebar = b1 − b0, giving Pr[0]=1/2, Pr[±1]=1/4."""
    nbytes = (2 * count + 7) // 8
    buf    = _n._backend.XOF(seed + bytes([nonce & 0xff]), nbytes)
    result: List[int] = []
    for idx in range(count):
        b0 = (buf[(2 * idx) >> 3] >> ((2 * idx) & 7)) & 1
        b1 = (buf[(2 * idx + 1) >> 3] >> ((2 * idx + 1) & 7)) & 1
        result.append(b1 - b0)
    return result


def PExt_row(row: List[Poly], q: int, ebar: List[int]) -> Tuple[List[int], List[int]]:
    """PExt for the compact 1-row DH product — Definition 4.

    Applies randomized doubling to the first N_KEY coefficients of `row`:
        v_bar = (2v − ebar_i) mod 2q;  h_i = c(v_bar),  k_i = b(v_bar).
    ebar must be a flat list of at least N_KEY values in {-1, 0, 1}.
    Returns (h_bits, k_bits), each N_KEY bits.
    """
    flat = [c for poly in row for c in poly]
    h_bits: List[int] = []
    k_bits: List[int] = []
    for idx, v in enumerate(flat[:N_KEY]):
        e    = ebar[idx]
        vbar = (2 * v - e) % (2 * q)
        h_bits.append(_n.c_val(vbar, q))
        k_bits.append(_n.b_val(vbar, q))
    return h_bits, k_bits


def PRec_row(row: List[Poly], h_bits: List[int], q: int) -> List[int]:
    """PRec for the compact 1-row DH product — Definition 4.

    For each coefficient w with hint h_i: k'_i = rec(2w mod 2q, h_i, q).
    """
    flat = [c for poly in row for c in poly]
    return [_n.rec((2 * w) % (2 * q), h, q) for w, h in zip(flat, h_bits)]


# ═════════════════════════════════════════════════════════════════
# Compact key generation  (shared by all four compact schemes)
# ═════════════════════════════════════════════════════════════════

def naibi_compact_keygen(
        setup: Setup,
        s_seed: Optional[bytes] = None,
        e_seed: Optional[bytes] = None,
) -> Tuple[List[int], List[Poly]]:
    """
    Compute t = A·rho(s)+e and compress only row 0 to tau_hat.

    Returns (tau_hat_coeffs, sk=s) where tau_hat_coeffs is a flat
    list of k·n d_t-bit integers, ready for pack_dbits.

    Matches C pke_core_keygen: s_seed and e_seed are independent 32-byte seeds;
    s uses nonces 0..k-1 from s_seed, E uses nonces 0..k²-1 from e_seed.
    """
    n, q, eta, k = setup.n, setup.q, setup.eta, setup.k
    s_seed = s_seed if s_seed is not None else _n._backend.randombytes(32)
    e_seed = e_seed if e_seed is not None else _n._backend.randombytes(32)
    # Fix C: resample s until invertible in A_alpha (Algorithm 1, line 2).
    # Prob. of needing a resample ≤ n/q^k ≈ 2^{-20}; terminates on first try almost always.
    nonce = 0
    while True:
        s = _n.sample_secret(s_seed, nonce, n, eta, q, k)
        if _is_invertible_A_alpha(s, q):
            break
        nonce += k
    # Fix A: compute only row 0 of t = A·rho(s)+e (Algorithm 1: "only row 0 of t_P is formed").
    # Row 0 of error e uses nonces 0..k-1 from e_seed, matching sample_error_matrix row 0.
    e_row = [_n.sample_cbd(e_seed, j, n, eta, q) for j in range(k)]
    row0_AS = row_mul_rho(setup.A[0], s, q)
    row0_t = [_n.poly_add(row0_AS[j], e_row[j], q) for j in range(k)]
    tau_hat_coeffs = compress_row(row0_t, setup.d_t, q)
    return tau_hat_coeffs, s


# ── pk serialisation helpers ─────────────────────────────────────

def _bytes_compact_pk(tau_coeffs: List[int], setup: Setup) -> bytes:
    """Wire format: seed_A (32 B) || pack_dbits(tau_hat, d_t)."""
    return setup.seed_A + _n.pack_dbits(tau_coeffs, setup.d_t)


def _parse_compact_pk(pk_bytes: bytes, level: str) -> Tuple[Setup, List[int]]:
    """Parse compact pk_bytes back into (setup, tau_hat_coeffs)."""
    p = _n.PARAMS[level]
    k, n, d_t = p["k"], p["n"], p["d_t"]
    seed_A = pk_bytes[:32]
    tau_coeffs = _n.unpack_dbits(pk_bytes[32:], k * n, d_t)
    setup = Setup(level, seed_A=seed_A)
    return setup, tau_coeffs


# ═════════════════════════════════════════════════════════════════
# NAIBI-compact NI-DH  (static-static, 1-pass, 32-byte hint)
# ═════════════════════════════════════════════════════════════════

def nidh_compact_derive_A(
        setup: Setup,
        sk_A: List[Poly],
        pk_A_bytes: bytes,
        pk_B_bytes: bytes,
        pk_B_row_coeffs: List[int],
) -> Tuple[bytes, bytes]:
    """Compact initiator (Alice): compute row-0 DH product, emit 32-byte hint.

    [EXCLUDED MODE — kept for reference/cryptanalysis only; Remark 5]
    Returns (K_A, h_bytes) where h_bytes is exactly 32 bytes.
    """
    n, q, eta, k = setup.n, setup.q, setup.eta, setup.k
    tau_B_prime = decompress_row(pk_B_row_coeffs, setup.d_t, q, n, k)
    e_pp_row    = sample_error_matrix(_n._backend.randombytes(32), 0, n, eta, q, k)[0]
    r_row_raw   = row_mul_rho(tau_B_prime, sk_A, q)
    r_row       = [_n.poly_add(r_row_raw[j], e_pp_row[j], q) for j in range(k)]
    ebar        = _sample_ebar_flat(_n._backend.randombytes(32), 0, N_KEY)
    h_bits, k_bits = PExt_row(r_row, q, ebar)
    pkmin, pkmax = _n._canonical_pk_order(pk_A_bytes, pk_B_bytes)
    K = _n.KDF(_n.pack_bits(k_bits) + _n.H(pkmin) + _n.H(pkmax))
    return K, _n.pack_bits(h_bits)


def nidh_compact_derive_B(
        setup: Setup,
        sk_B: List[Poly],
        pk_A_bytes: bytes,
        pk_B_bytes: bytes,
        pk_A_row_coeffs: List[int],
        h_A: bytes,
) -> bytes:
    """
    Compact responder (Bob): recover K_B from Alice's 32-byte hint.
    """
    n, q, k = setup.n, setup.q, setup.k
    tau_A_prime = decompress_row(pk_A_row_coeffs, setup.d_t, q, n, k)
    r_row = row_mul_rho(tau_A_prime, sk_B, q)
    h_bits = _n.unpack_bits(h_A, N_KEY)
    k_bits = PRec_row(r_row, h_bits, q)
    pkmin, pkmax = _n._canonical_pk_order(pk_A_bytes, pk_B_bytes)
    return _n.KDF(_n.pack_bits(k_bits) + _n.H(pkmin) + _n.H(pkmax))


# ═════════════════════════════════════════════════════════════════
# NAIBI-compact ES-DH  (ephemeral-static, two-pass with MAC)
#
# CORRECTED hint direction (mirrors full Algorithm 4 / alg:dhes; the compact
# appendix states the four schemes "still share all code, the only
# modification being that the kernels process row 0 alone").  The *ephemeral*
# party (Alice) emits the 32-byte hint on tau'_B·rho(s_A^eph) + e''_A; the
# *long-term* party (Bob) only recovers via PRec and replies with a MAC,
# emitting no hint.  An earlier draft had Bob emit the hint on
# u_hat'_A·rho(s_B), which an active initiator breaks by key-mismatch.
# ═════════════════════════════════════════════════════════════════

def esdh_compact_alice_pass1(
        setup: Setup,
        pk_B_bytes: bytes,
        pk_B_row_coeffs: List[int],
) -> Tuple[bytes, bytes, bytes]:
    """Alice (ephemeral, hint emitter) — compact Pass 1.

    Samples a fresh ephemeral, sends Compress(u_A[0,:], d_u), and emits the
    Peikert hint on r_row = tau'_B·rho(s_A^eph) + e''_A (Remark 5: fresh
    one-row e''_A; Definition 4: randomized-doubling ebar).
    Returns (u_hat_bytes, h_A_bytes, K_A); K_A is held until the MAC checks.
    """
    n, q, eta, k = setup.n, setup.q, setup.eta, setup.k
    s_seed = _n._backend.randombytes(32)
    e_seed = _n._backend.randombytes(32)
    s = _n.sample_secret(s_seed, 0, n, eta, q, k)
    E = sample_error_matrix(e_seed, 0, n, eta, q, k)      # separate seed, nonce 0
    u = _n.mat_add(_n.mat_mul(setup.A, _n.rho_k(s, q), q), E, q)
    u_hat_bytes = _n.pack_dbits(compress_row(u[0], setup.d_u, q), setup.d_u)
    # Hint reconciles the *ephemeral* secret: tau'_B·rho(s_A^eph) + e''_A
    tau_B_prime = decompress_row(pk_B_row_coeffs, setup.d_t, q, n, k)
    e_pp_row    = sample_error_matrix(_n._backend.randombytes(32), 0, n, eta, q, k)[0]
    r_row_raw   = row_mul_rho(tau_B_prime, s, q)
    r_row       = [_n.poly_add(r_row_raw[j], e_pp_row[j], q) for j in range(k)]
    ebar        = _sample_ebar_flat(_n._backend.randombytes(32), 0, N_KEY)
    h_bits, k_bits = PExt_row(r_row, q, ebar)
    K_A = _n.KDF(_n.pack_bits(k_bits) + u_hat_bytes + pk_B_bytes)
    return u_hat_bytes, _n.pack_bits(h_bits), K_A


def esdh_compact_bob(
        setup: Setup,
        sk_B: List[Poly],
        pk_B_bytes: bytes,
        u_hat_bytes: bytes,
        h_A: bytes,
) -> Tuple[bytes, bytes]:
    """Bob (long-term, recoverer) — compact Pass 2.

    Recovers k_B = PRec(u_hat'_A·rho(s_B), h_A) and replies with a MAC only.
    Bob emits no hint, so the reused s_B never appears in transmitted
    reconciliation data.
    """
    n, q, k = setup.n, setup.q, setup.k
    u_hat_coeffs = _n.unpack_dbits(u_hat_bytes, k * n, setup.d_u)
    u_hat_row    = decompress_row(u_hat_coeffs, setup.d_u, q, n, k)
    r_row  = row_mul_rho(u_hat_row, sk_B, q)
    h_bits = _n.unpack_bits(h_A, N_KEY)
    k_bits = PRec_row(r_row, h_bits, q)
    K_B = _n.KDF(_n.pack_bits(k_bits) + u_hat_bytes + pk_B_bytes)
    tau = _n.MAC(K_B, u_hat_bytes + pk_B_bytes)
    return K_B, tau


def esdh_compact_alice_finalise(
        K_A: bytes,
        u_hat_bytes: bytes,
        pk_B_bytes: bytes,
        tau: bytes,
) -> Optional[bytes]:
    """Alice verifies Bob's confirmation MAC against her precomputed K_A.

    Returns K_A on success, None on MAC failure.
    """
    if _hmac.compare_digest(_n.MAC(K_A, u_hat_bytes + pk_B_bytes), tau):
        return K_A
    return None


# ═════════════════════════════════════════════════════════════════
# NAIBI-compact EE-DH  (ephemeral-ephemeral, two-pass, PFS)
# ═════════════════════════════════════════════════════════════════

def _row_to_bytes(row: List[Poly], q: int) -> bytes:
    """Serialise a 1×k row to bytes for transcript binding."""
    bpc = (q.bit_length() + 7) // 8
    out = bytearray()
    for poly in row:
        for c in poly:
            out += c.to_bytes(bpc, "little")
    return bytes(out)


def eedh_compact_alice_pass1(setup: Setup) -> Tuple[List[Poly], List[Poly]]:
    """
    Alice samples an ephemeral key; returns (u_A_row, s_A).
    u_A_row is row 0 of A·rho(s_A)+e_A (full-precision, not compressed,
    since EE-DH does not compress the first pass in the reference scheme).
    """
    n, q, eta, k = setup.n, setup.q, setup.eta, setup.k
    s_seed = _n._backend.randombytes(32)
    e_seed = _n._backend.randombytes(32)
    s = _n.sample_secret(s_seed, 0, n, eta, q, k)
    E = sample_error_matrix(e_seed, 0, n, eta, q, k)      # separate seed, nonce 0
    u = _n.mat_add(_n.mat_mul(setup.A, _n.rho_k(s, q), q), E, q)
    return u[0], s    # row 0, ephemeral secret


def eedh_compact_bob(
        setup: Setup,
        uA_row: List[Poly],
) -> Tuple[bytes, List[Poly], bytes]:
    """Bob samples an ephemeral key, computes compact DH product.

    Adds fresh e'' (Remark 5) and randomized-doubling ebar (Definition 4).
    Returns (K_B, uB_row, h_B_bytes).
    """
    n, q, eta, k = setup.n, setup.q, setup.eta, setup.k
    s_seed = _n._backend.randombytes(32)
    e_seed = _n._backend.randombytes(32)
    sB = _n.sample_secret(s_seed, 0, n, eta, q, k)
    EB = sample_error_matrix(e_seed, 0, n, eta, q, k)     # separate seed, nonce 0
    uB = _n.mat_add(_n.mat_mul(setup.A, _n.rho_k(sB, q), q), EB, q)
    uB_row       = uB[0]
    e_pp_row     = sample_error_matrix(_n._backend.randombytes(32), 0, n, eta, q, k)[0]
    r_row_raw    = row_mul_rho(uA_row, sB, q)
    r_row        = [_n.poly_add(r_row_raw[j], e_pp_row[j], q) for j in range(k)]
    ebar         = _sample_ebar_flat(_n._backend.randombytes(32), 0, N_KEY)
    h_bits, k_bits = PExt_row(r_row, q, ebar)
    K_B = _n.KDF(_n.pack_bits(k_bits)
                 + _row_to_bytes(uA_row, q)
                 + _row_to_bytes(uB_row, q))
    return K_B, uB_row, _n.pack_bits(h_bits)


def eedh_compact_alice_finalise(
        setup: Setup,
        sA: List[Poly],
        uA_row: List[Poly],
        uB_row: List[Poly],
        h_B: bytes,
) -> bytes:
    """Alice finalises compact EE-DH using Bob's row and hint."""
    r_row = row_mul_rho(uB_row, sA, setup.q)
    h_bits = _n.unpack_bits(h_B, N_KEY)
    k_bits = PRec_row(r_row, h_bits, setup.q)
    return _n.KDF(_n.pack_bits(k_bits)
                  + _row_to_bytes(uA_row, setup.q)
                  + _row_to_bytes(uB_row, setup.q))


# ═════════════════════════════════════════════════════════════════
# NAIBI-compact PKE-OTP  (IND-CPA; hashed-ElGamal + OTP over one row)
# ═════════════════════════════════════════════════════════════════

def pke_compact_keygen(
        level: str = "NGCC-128",
) -> Tuple[Tuple[bytes, List[int]], Tuple[Setup, List[Poly]]]:
    """
    Returns ((pk_bytes, tau_hat_coeffs), (setup, s)).
      pk_bytes = seed_A (32 B) || pack_dbits(tau_hat, d_t)
    """
    setup = Setup(level)
    s_seed = _n._backend.randombytes(32)
    e_seed = _n._backend.randombytes(32)
    tau_hat_coeffs, s = naibi_compact_keygen(setup, s_seed=s_seed, e_seed=e_seed)
    pk_bytes = _bytes_compact_pk(tau_hat_coeffs, setup)
    return (pk_bytes, tau_hat_coeffs), (setup, s)


def pke_compact_enc(
        level: str,
        pk_bytes: bytes,
        m: bytes,
        coins: Optional[bytes] = None,
) -> bytes:
    """
    Compact encryption of a 32-byte message m.

    ct = pack_dbits(u_hat_row, d_u) || c || pack_bits(h)
         where  u_hat_row = Compress((A·rho(s')+e')[0,:], d_u)   [k·n coeffs]
                (h, k)    = PExt_row(tau_prime · rho(s'))
                c         = m XOR H(pack_bits(k))

    Ciphertext length:  (k·n·d_u + 7)//8  +  32  +  32  bytes.
    """
    if len(m) != _n.SS_BYTES:
        raise ValueError(f"message must be {_n.SS_BYTES} bytes")
    setup, tau_coeffs = _parse_compact_pk(pk_bytes, level)
    n, q, eta, k = setup.n, setup.q, setup.eta, setup.k
    r = coins if coins is not None else _n._backend.randombytes(32)
    # Fix B: compact coin expansion matching Algorithm 7 (ê', ê'' ∈ R_q^{1×k}).
    # Nonce layout: s'→0..k-1, ê'→k..2k-1, ê''→2k..3k-1, ebar→3k.
    sp          = _n.sample_secret(r, 0, n, eta, q, k)
    e_prime_row = [_n.sample_cbd(r, k + j, n, eta, q) for j in range(k)]
    e_pp_row    = [_n.sample_cbd(r, 2 * k + j, n, eta, q) for j in range(k)]
    ebar        = _sample_ebar_flat(r, 3 * k, N_KEY)
    # Compact ephemeral: row 0 of A·rho(s')+e' (only row 0 formed)
    u_row_raw = row_mul_rho(setup.A[0], sp, q)
    u_row     = [_n.poly_add(u_row_raw[j], e_prime_row[j], q) for j in range(k)]
    u_hat_row_coeffs = compress_row(u_row, setup.d_u, q)
    # Compact DH product with fresh e'' (Remark 5)
    tau_prime = decompress_row(tau_coeffs, setup.d_t, q, n, k)
    r_row_raw = row_mul_rho(tau_prime, sp, q)
    r_row     = [_n.poly_add(r_row_raw[j], e_pp_row[j], q) for j in range(k)]
    h_bits, k_bits = PExt_row(r_row, q, ebar)
    K = _n.H(_n.pack_bits(k_bits))
    c = bytes(x ^ y for x, y in zip(m, K))
    return _n.pack_dbits(u_hat_row_coeffs, setup.d_u) + c + _n.pack_bits(h_bits)


def pke_compact_dec(
        level: str,
        sk_bundle: Tuple[Setup, List[Poly]],
        ct: bytes,
) -> bytes:
    """
    Compact decryption: recover m from ct.
    """
    setup, s = sk_bundle
    n, q, k = setup.n, setup.q, setup.k
    u_hat_len  = (k * n * setup.d_u + 7) // 8
    h_len      = (N_KEY + 7) // 8               # 32 bytes
    u_hat_bytes = ct[:u_hat_len]
    c           = ct[u_hat_len : u_hat_len + _n.SS_BYTES]
    h_bytes     = ct[u_hat_len + _n.SS_BYTES : u_hat_len + _n.SS_BYTES + h_len]
    u_hat_coeffs = _n.unpack_dbits(u_hat_bytes, k * n, setup.d_u)
    u_hat_row    = decompress_row(u_hat_coeffs, setup.d_u, q, n, k)
    r_row  = row_mul_rho(u_hat_row, s, q)
    h_bits = _n.unpack_bits(h_bytes, N_KEY)
    k_bits = PRec_row(r_row, h_bits, q)
    K = _n.H(_n.pack_bits(k_bits))
    return bytes(x ^ y for x, y in zip(c, K))


# ═════════════════════════════════════════════════════════════════
# NAIBI-compact KEM  (FO-not-perp of compact PKE-OTP)
# ═════════════════════════════════════════════════════════════════

def kem_compact_keygen(level: str = "NGCC-128"):
    """
    Returns (pk_bytes, sk_bundle) for the compact KEM.
    sk_bundle = (setup, s, pk_bytes, H(pk_bytes), z).
    """
    pk, (setup, s) = pke_compact_keygen(level)
    pk_bytes, _ = pk
    z = _n._backend.randombytes(32)
    sk_bundle = (setup, s, pk_bytes, _n.H(pk_bytes), z)
    return pk_bytes, sk_bundle


def kem_compact_encaps(level: str, pk_bytes: bytes) -> Tuple[bytes, bytes]:
    """Returns (ct, shared_secret)."""
    m = _n._backend.randombytes(_n.SS_BYTES)
    Kbar, r = _n.G(m + _n.H(pk_bytes))
    ct = pke_compact_enc(level, pk_bytes, m, coins=r)
    ss = _n.KDF(Kbar + _n.H(ct))
    return ct, ss


def kem_compact_decaps(level: str, sk_bundle, ct: bytes) -> bytes:
    """Returns shared_secret (implicit rejection on failure)."""
    setup, s, pk_bytes, h_pk, z = sk_bundle
    m_prime = pke_compact_dec(level, (setup, s), ct)
    Kbar_p, r_p = _n.G(m_prime + h_pk)
    ct_prime = pke_compact_enc(level, pk_bytes, m_prime, coins=r_p)
    if _hmac.compare_digest(ct_prime, ct):
        return _n.KDF(Kbar_p + _n.H(ct))
    return _n.KDF(z + _n.H(ct))


# ═════════════════════════════════════════════════════════════════
# Self-test
# ═════════════════════════════════════════════════════════════════

def selftest(level: str = "NGCC-128", verbose: bool = True) -> None:
    """Run all compact schemes and assert correctness."""
    p = _n.PARAMS[level]
    k, n = p["k"], p["n"]
    if verbose:
        print(f"\n=== NAIBI-compact {level}  (k={k}, n={n}, q={p['q']}) ===")

    setup = Setup(level)

    # ── compact NI-DH ───────────────────────────────────────────
    tA_c, skA = naibi_compact_keygen(setup)
    tB_c, skB = naibi_compact_keygen(setup)
    pkA = _bytes_compact_pk(tA_c, setup)
    pkB = _bytes_compact_pk(tB_c, setup)
    K_A, h_A = nidh_compact_derive_A(setup, skA, pkA, pkB, tB_c)
    K_B = nidh_compact_derive_B(setup, skB, pkA, pkB, tA_c, h_A)
    assert K_A == K_B, "compact NI-DH agreement failed"
    if verbose:
        print(f"  NI-DH   OK [excluded mode]  K={K_A.hex()[:24]}…"
              f"  |pk|={len(pkA)} B  |hint|={len(h_A)} B")

    # ── compact ES-DH  (ephemeral party emits the hint) ─────────
    tB2_c, skB2 = naibi_compact_keygen(setup)
    pkB2 = _bytes_compact_pk(tB2_c, setup)
    u_hat_b, h_A, K_A2 = esdh_compact_alice_pass1(setup, pkB2, tB2_c)
    K_B2, tau = esdh_compact_bob(setup, skB2, pkB2, u_hat_b, h_A)
    K_A2 = esdh_compact_alice_finalise(K_A2, u_hat_b, pkB2, tau)
    assert K_A2 is not None and K_A2 == K_B2, "compact ES-DH agreement failed"
    if verbose:
        print(f"  ES-DH   OK  K={K_A2.hex()[:24]}…")

    # ── compact EE-DH ───────────────────────────────────────────
    uA_row, sA = eedh_compact_alice_pass1(setup)
    K_B3, uB_row, h_B3 = eedh_compact_bob(setup, uA_row)
    K_A3 = eedh_compact_alice_finalise(setup, sA, uA_row, uB_row, h_B3)
    assert K_A3 == K_B3, "compact EE-DH agreement failed"
    if verbose:
        print(f"  EE-DH   OK  K={K_A3.hex()[:24]}…")

    # ── compact PKE-OTP ─────────────────────────────────────────
    pk_cpt, sk_cpt = pke_compact_keygen(level)
    pk_bytes_cpt, _ = pk_cpt
    m = _n._backend.randombytes(_n.SS_BYTES)
    ct_cpt = pke_compact_enc(level, pk_bytes_cpt, m)
    m2 = pke_compact_dec(level, sk_cpt, ct_cpt)
    assert m == m2, "compact PKE-OTP decryption failed"
    if verbose:
        print(f"  PKE-OTP OK  |pk|={len(pk_bytes_cpt)} B  |ct|={len(ct_cpt)} B")

    # ── compact KEM ─────────────────────────────────────────────
    pk_km, sk_km = kem_compact_keygen(level)
    ct_km, ss_enc = kem_compact_encaps(level, pk_km)
    ss_dec = kem_compact_decaps(level, sk_km, ct_km)
    assert ss_enc == ss_dec, "compact KEM agreement failed"
    bad = bytearray(ct_km)
    bad[0] ^= 0x01
    ss_bad = kem_compact_decaps(level, sk_km, bytes(bad))
    assert ss_bad != ss_enc, "compact KEM implicit rejection broken"
    if verbose:
        print(f"  KEM     OK  ss={ss_enc.hex()[:24]}…  "
              f"|pk|={len(pk_km)} B  |ct|={len(ct_km)} B")


def size_report(level: str = "NGCC-128") -> None:
    """Print compact vs. full-matrix size comparison for a given level."""
    p = _n.PARAMS[level]
    k, n, d_t, d_u = p["k"], p["n"], p["d_t"], p["d_u"]
    pk_full  = 32 + k * k * n * d_t // 8
    ct_full  = k * k * n * d_u // 8 + 32 + k * k * n // 8
    pk_cpt   = 32 + k * n * d_t // 8
    ct_cpt   = k * n * d_u // 8 + 32 + 32
    sk_cpt   = k * n // 4 + pk_cpt + 64
    hint_full = k * k * n // 8
    hint_cpt  = 32
    print(f"{level} (k={k}, n={n}):")
    print(f"  Full:    |pk|={pk_full} B  |ct|={ct_full} B  hint={hint_full} B")
    print(f"  Compact: |pk|={pk_cpt} B  |ct|={ct_cpt} B  |sk|={sk_cpt} B  hint={hint_cpt} B")
    print(f"  Factor:  pk ×{pk_full/pk_cpt:.2f}  ct ×{ct_full/ct_cpt:.2f}")


if __name__ == "__main__":
    import time

    print("══ Size report ══════════════════════════════")
    for lvl in ("NGCC-128", "NGCC-256", "NGCC-512"):
        size_report(lvl)

    print("\n══ Correctness selftests ════════════════════")
    for lvl in ("NGCC-128", "NGCC-256", "NGCC-512"):
        t0 = time.time()
        selftest(lvl)
        print(f"  [{time.time() - t0:.1f}s]")
