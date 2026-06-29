#!/usr/bin/env python3
"""
KAT validator for NAIBI-compact and NAIBI-full KEM.

Replays the C DRNG sequence byte-for-byte and compares PK/SK/CT/SS
against the .txt test-vector files shipped with the C reference.
Requires the SM3 backend (matches C; SHA-3 backend is not interoperable).

Usage:
    python3 validate_kat.py [compact|full|all]   (default: all)

NGCC-512 differences vs NGCC-128/256 (see KEM_AlgorithmInstance.h):
    MSG_LEN=64, SS_LEN=64, Z_LEN=64, KBAR_LEN=64, COINS_LEN=32
    OTP in enc: XOF(key_bits, 64) instead of H(key_bits)
"""

import sys
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)

import naibi_full as _n
import naibi_compact as _c
from drng import DRNG, get_random_number

# Fixed nonce from C KAT_KEM.c: b"seed" * 16 = 64 bytes.
FIXED_NONCE = b"seed" * 16

# ─────────────────────────────────────────────────────────────────────
# Level-specific constants (C KEM_AlgorithmInstance.h)
# ─────────────────────────────────────────────────────────────────────
# NGCC-128/256: MSG_LEN=Z_LEN=KBAR_LEN=SS_LEN=32, OTP=H(key_bits)
# NGCC-512:     MSG_LEN=Z_LEN=KBAR_LEN=SS_LEN=64, OTP=XOF(key_bits,64)

def _level_params(level: str):
    """Return (msg_len, z_len, kbar_len, ss_len, use_xof_otp) for the given level."""
    if level == "NGCC-512":
        return 64, 64, 64, 64, True
    return 32, 32, 32, 32, False


# ─────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────

def _drng(drng: DRNG, n_bytes: int) -> bytes:
    """Draw n_bytes from drng (C get_random_number with n_bytes*8 bits)."""
    buf = bytearray(n_bytes)
    get_random_number(drng, buf, n_bytes * 8)
    return bytes(buf)


def _pack_s(s_polys, n: int, k: int, q: int) -> bytes:
    """Pack ternary s as 2 bits/coef: 0→0, 1→1, Q-1→3 (matches C pack_s_alg)."""
    codes = []
    for v in range(k):
        for i in range(n):
            c = s_polys[v][i]
            codes.append(0 if c == 0 else 1 if c == 1 else 3)
    return _n.pack_dbits(codes, 2)


def _parse_kat(path: str):
    """Parse a KAT .txt file into a list of dicts with bytes values."""
    entries, current = [], {}
    with open(path) as fh:
        for raw in fh:
            line = raw.strip()
            if not line:
                if current:
                    entries.append(current)
                    current = {}
                continue
            if '=' not in line:
                continue
            key, val = line.split('=', 1)
            key, val = key.strip(), val.strip()
            if key in ('Count', 'Seed_Len', 'PK_Len', 'SK_Len', 'CT_Len', 'SS_Len'):
                current[key] = int(val)
            elif key in ('Seed', 'PK', 'SK', 'CT', 'SS'):
                current[key] = bytes.fromhex(val)
    if current:
        entries.append(current)
    return entries


def _parse_kex_kat(path: str):
    """Parse a KEX KAT .txt file (NI-DH-ES format) into a list of dicts."""
    int_fields = {
        'Count', 'Seed_Len', 'Pass_Num',
        'PKa_Len', 'SKa_Len', 'Init_Sta_Len',
        'PKb_Len', 'SKb_Len', 'Init_Stb_Len',
        'Pass1_Sta_Len', 'M1_Len', 'SS_Len',
    }
    hex_fields = {
        'Seed', 'PKa', 'SKa', 'Init_Sta',
        'PKb', 'SKb', 'Init_Stb', 'Pass1_Sta', 'M1', 'SS',
    }
    entries, current = [], {}
    with open(path) as fh:
        for raw in fh:
            line = raw.strip()
            if not line:
                if current:
                    entries.append(current)
                    current = {}
                continue
            if '=' not in line:
                continue
            key, val = line.split('=', 1)
            key, val = key.strip(), val.strip()
            if key in int_fields:
                current[key] = int(val) if val else 0
            elif key in hex_fields:
                current[key] = bytes.fromhex(val)
    if current:
        entries.append(current)
    return entries


def _check(errors, count, field, computed, expected):
    if computed == expected:
        return True
    errors.append(f"  Count={count}: {field} MISMATCH")
    for i, (a, b) in enumerate(zip(computed, expected)):
        if a != b:
            errors.append(f"    first diff at byte {i}: got {a:02x}, want {b:02x}")
            break
    return False


def _G(data: bytes, kbar_len: int) -> tuple:
    """G function: XOF(data) → (Kbar=kbar_len bytes, coins=32 bytes)."""
    full = _n._backend.XOF(data, kbar_len + 32)
    return full[:kbar_len], full[kbar_len:]


# ─────────────────────────────────────────────────────────────────────
# NGCC-512 PKE encryption (different OTP and message size)
# ─────────────────────────────────────────────────────────────────────

def _compact_enc_512(pk_bytes: bytes, m: bytes, coins: bytes) -> bytes:
    """Compact PKE encryption for NGCC-512 (MSG_LEN=64, OTP=XOF(key_bits,64))."""
    level = "NGCC-512"
    setup, tau_coeffs = _c._parse_compact_pk(pk_bytes, level)
    n, q, eta, k = setup.n, setup.q, setup.eta, setup.k
    r = coins
    sp       = _n.sample_secret(r, 0, n, eta, q, k)
    Ep       = _c.sample_error_matrix(r, k, n, eta, q, k)
    e_pp_row = _c.sample_error_matrix(r, k + k * k, n, eta, q, k)[0]
    ebar     = _c._sample_ebar_flat(r, k + 2 * k * k, _c.N_KEY)
    u_full   = _n.mat_add(_n.mat_mul(setup.A, _n.rho_k(sp, q), q), Ep, q)
    u_hat_row_coeffs = _c.compress_row(u_full[0], setup.d_u, q)
    tau_prime = _c.decompress_row(tau_coeffs, setup.d_t, q, n, k)
    r_row_raw = _c.row_mul_rho(tau_prime, sp, q)
    r_row     = [_n.poly_add(r_row_raw[j], e_pp_row[j], q) for j in range(k)]
    h_bits, k_bits = _c.PExt_row(r_row, q, ebar)
    k_bits_packed = _n.pack_bits(k_bits)               # 32 bytes (HINT_BYTES)
    K_otp = _n._backend.XOF(k_bits_packed, 64)         # XOF(key_bits, MSG_LEN=64)
    c = bytes(x ^ y for x, y in zip(m, K_otp))        # 64-byte ciphertext chunk
    return _n.pack_dbits(u_hat_row_coeffs, setup.d_u) + c + _n.pack_bits(h_bits)


def _full_enc_512(pk_bytes: bytes, m: bytes, coins: bytes) -> bytes:
    """Full-matrix PKE encryption for NGCC-512 (MSG_LEN=64, OTP=XOF(key_bits,64))."""
    level = "NGCC-512"
    setup, t_coeffs = _n._parse_pk(pk_bytes, level)
    n, q, eta, k = setup.n, setup.q, setup.eta, setup.k
    r    = coins
    sp   = _n.sample_secret(r, 0, n, eta, q, k)
    Ep   = _n.sample_error_matrix(r, k, n, eta, q, k)
    e_pp = _n.sample_error_matrix(r, k + k * k, n, eta, q, k)
    ebar = _n._sample_ebar_matrix(r, k + 2 * k * k, k, n)
    u       = _n.mat_add(_n.mat_mul(setup.A, _n.rho_k(sp, q), q), Ep, q)
    u_bar   = _n.compress_mat(u, setup.d_u, q)        # flat list of k²·n coefficients
    t_prime = _n.decompress_mat(t_coeffs, setup.d_t, q, n, k)
    r_mat   = _n.mat_add(_n.mat_mul(t_prime, _n.rho_k(sp, q), q), e_pp, q)
    h_bits, k_bits = _n.PExt_mat(r_mat, q, ebar)      # both flat lists of bits
    k_bits_packed = _n.pack_bits(k_bits)               # HINT_BYTES = k²·n/8 bytes
    K_otp = _n._backend.XOF(k_bits_packed, 64)        # XOF(HINT_BYTES → MSG_LEN=64)
    c = bytes(x ^ y for x, y in zip(m, K_otp))
    return _n.pack_dbits(u_bar, setup.d_u) + c + _n.pack_bits(h_bits)


# ─────────────────────────────────────────────────────────────────────
# Compact KEM KAT validator
# ─────────────────────────────────────────────────────────────────────

def validate_compact(level: str, kat_path: str):
    _n.set_backend("sm3")
    p   = _n.PARAMS[level]
    k, n, q = p["k"], p["n"], p["q"]
    msg_len, z_len, kbar_len, ss_len, use_xof_otp = _level_params(level)

    entries    = _parse_kat(kat_path)
    drng_seed  = DRNG(seed=FIXED_NONCE)
    errors     = []

    for entry in entries:
        count = entry["Count"]

        seed64 = _drng(drng_seed, 64)
        if seed64 != entry["Seed"]:
            errors.append(f"  Count={count}: outer Seed mismatch — DRNG replay broken")
            break

        drng = DRNG(seed=seed64)

        # ── KeyGen ──────────────────────────────────────────────────
        seedA  = _drng(drng, 32)
        s_seed = _drng(drng, 32)
        e_seed = _drng(drng, 32)

        setup         = _n.Setup(level, seed_A=seedA)
        tau_coeffs, s = _c.naibi_compact_keygen(setup, s_seed=s_seed, e_seed=e_seed)

        z = _drng(drng, z_len)   # 32 for NGCC-128/256, 64 for NGCC-512

        pk_bytes = _c._bytes_compact_pk(tau_coeffs, setup)
        h_pk     = _n.H(pk_bytes)
        s_packed = _pack_s(s, n, k, q)
        sk_bytes = s_packed + pk_bytes + h_pk + z

        # ── Encaps ──────────────────────────────────────────────────
        m        = _drng(drng, msg_len)   # 32 or 64 bytes
        Kbar, r  = _G(m + h_pk, kbar_len)

        if use_xof_otp:
            ct = _compact_enc_512(pk_bytes, m, r)
        else:
            ct = _c.pke_compact_enc(level, pk_bytes, m, coins=r)

        ss = _n.KDF(Kbar + _n.H(ct), length=ss_len)

        # ── Checks ──────────────────────────────────────────────────
        ok = True
        ok &= _check(errors, count, "PK", pk_bytes, entry["PK"])
        if not _check(errors, count, "SK", sk_bytes, entry["SK"]):
            ok = False
            ns = len(s_packed); npk = len(pk_bytes)
            if s_packed != entry["SK"][:ns]:
                errors.append("    → pack_s differs")
            elif pk_bytes != entry["SK"][ns:ns+npk]:
                errors.append("    → pk differs")
            elif h_pk != entry["SK"][ns+npk:ns+npk+32]:
                errors.append("    → H(pk) differs")
            else:
                errors.append("    → z differs")
        ok &= _check(errors, count, "CT", ct,       entry["CT"])
        ok &= _check(errors, count, "SS", ss,       entry["SS"])

        status = "OK" if ok else "FAIL"
        print(f"  Count={count}: {status}  SS={ss.hex()[:16]}…")

    return errors


# ─────────────────────────────────────────────────────────────────────
# Full KEM KAT validator
# ─────────────────────────────────────────────────────────────────────

def validate_full(level: str, kat_path: str):
    _n.set_backend("sm3")
    p   = _n.PARAMS[level]
    k, n, q = p["k"], p["n"], p["q"]
    msg_len, z_len, kbar_len, ss_len, use_xof_otp = _level_params(level)

    entries    = _parse_kat(kat_path)
    drng_seed  = DRNG(seed=FIXED_NONCE)
    errors     = []

    for entry in entries:
        count = entry["Count"]

        seed64 = _drng(drng_seed, 64)
        if seed64 != entry["Seed"]:
            errors.append(f"  Count={count}: outer Seed mismatch — DRNG replay broken")
            break

        drng = DRNG(seed=seed64)

        # ── KeyGen ──────────────────────────────────────────────────
        seedA  = _drng(drng, 32)
        s_seed = _drng(drng, 32)
        e_seed = _drng(drng, 32)

        setup      = _n.Setup(level, seed_A=seedA)
        t_coeffs, s = _n.naibi_keygen(setup, s_seed=s_seed, e_seed=e_seed)

        z = _drng(drng, z_len)

        pk_bytes = setup.seed_A + _n.pack_dbits(t_coeffs, setup.d_t)
        h_pk     = _n.H(pk_bytes)
        s_packed = _pack_s(s, n, k, q)
        sk_bytes = s_packed + pk_bytes + h_pk + z

        # ── Encaps ──────────────────────────────────────────────────
        m        = _drng(drng, msg_len)
        Kbar, r  = _G(m + h_pk, kbar_len)

        if use_xof_otp:
            ct = _full_enc_512(pk_bytes, m, r)
        else:
            ct = _n.pke_enc(level, pk_bytes, m, coins=r)

        ss = _n.KDF(Kbar + _n.H(ct), length=ss_len)

        # ── Checks ──────────────────────────────────────────────────
        ok = True
        ok &= _check(errors, count, "PK", pk_bytes, entry["PK"])
        if not _check(errors, count, "SK", sk_bytes, entry["SK"]):
            ok = False
            ns = len(s_packed); npk = len(pk_bytes)
            if s_packed != entry["SK"][:ns]:
                errors.append("    → pack_s differs")
            elif pk_bytes != entry["SK"][ns:ns+npk]:
                errors.append("    → pk differs")
            elif h_pk != entry["SK"][ns+npk:ns+npk+32]:
                errors.append("    → H(pk) differs")
            else:
                errors.append("    → z differs")
        ok &= _check(errors, count, "CT", ct,       entry["CT"])
        ok &= _check(errors, count, "SS", ss,       entry["SS"])

        status = "OK" if ok else "FAIL"
        print(f"  Count={count}: {status}  SS={ss.hex()[:16]}…")

    return errors


# ─────────────────────────────────────────────────────────────────────
# Compact KEX (NI-DH-ES) KAT validator  —  Algorithm 4
# ─────────────────────────────────────────────────────────────────────

def validate_kex_compact(level: str, kat_path: str):
    """Validate NI-DH-ES KEX KAT vectors for the compact (row-0) variant.

    Algorithm 4 replay (one-pass, no FO transform):
      B: (pkB, skB) = KeyGen()                         [kex_init_b]
      A: coins <- DRNG(32)
         expand_coins(coins):
           s'      = sample_secret(coins, nonce=0)
           e'_row  = [sample_cbd(coins, k+j) for j in range(k)]
           e''_row = [sample_cbd(coins, 2k+j) for j in range(k)]
           ebar    = sample_ebar_flat(coins, nonce=3k)
         ū_A      = Compress(A[0]·ρ(s') + e'_row, d_u)
         r_row    = τ'_B·ρ(s') + e''_row
         h_A, k_A = PExt_row(r_row; ebar)
         K_A      = KDF(k_A ‖ ū_A ‖ pkB)   [kex_generate_pass1_msg_a]
         M1       = ū_A ‖ h_A
    """
    _n.set_backend("sm3")
    p = _n.PARAMS[level]
    k, n, q, eta = p["k"], p["n"], p["q"], p["eta"]
    _, z_len, _, ss_len, _ = _level_params(level)

    entries   = _parse_kex_kat(kat_path)
    drng_seed = DRNG(seed=FIXED_NONCE)
    errors    = []

    for entry in entries:
        count = entry["Count"]

        seed64 = _drng(drng_seed, 64)
        if seed64 != entry["Seed"]:
            errors.append(f"  Count={count}: outer Seed mismatch — DRNG replay broken")
            break

        drng = DRNG(seed=seed64)

        # ── B's key generation (kex_init_b → naibi_kem_keygen) ──────
        seedA  = _drng(drng, 32)
        s_seed = _drng(drng, 32)
        e_seed = _drng(drng, 32)

        setup         = _n.Setup(level, seed_A=seedA)
        tau_coeffs, s = _c.naibi_compact_keygen(setup, s_seed=s_seed, e_seed=e_seed)

        z = _drng(drng, z_len)

        pkb_bytes = _c._bytes_compact_pk(tau_coeffs, setup)
        h_pkb     = _n.H(pkb_bytes)
        s_packed  = _pack_s(s, n, k, q)
        skb_bytes = s_packed + pkb_bytes + h_pkb + z

        # ── A's pass 1: expand_coins → Algorithm 4 DH ───────────────
        coins = _drng(drng, 32)

        # expand_coins nonce scheme (matches C expand_coins for COMPACT):
        #   nonce 0       → s'
        #   nonce k..2k-1 → e'_row (k polys)
        #   nonce 2k..3k-1→ e''_row (k polys)
        #   nonce 3k      → ebar
        sp      = _n.sample_secret(coins, 0, n, eta, q, k)
        e_prime = [_n.sample_cbd(coins, k + j, n, eta, q) for j in range(k)]
        e_pp    = [_n.sample_cbd(coins, 2*k + j, n, eta, q) for j in range(k)]
        ebar    = _c._sample_ebar_flat(coins, 3*k, _c.N_KEY)

        # ū_A = Compress(A[0]·ρ(s') + e'_row, d_u)
        u_row_raw    = _c.row_mul_rho(setup.A[0], sp, q)
        u_row        = [_n.poly_add(u_row_raw[j], e_prime[j], q) for j in range(k)]
        u_hat_bytes  = _n.pack_dbits(_c.compress_row(u_row, setup.d_u, q), setup.d_u)

        # r_row = τ'_B·ρ(s') + e''_row
        tau_B_prime = _c.decompress_row(tau_coeffs, setup.d_t, q, n, k)
        r_row_raw   = _c.row_mul_rho(tau_B_prime, sp, q)
        r_row       = [_n.poly_add(r_row_raw[j], e_pp[j], q) for j in range(k)]

        # (h_A, k_A) = PExt_row(r_row; ebar)
        h_bits, k_bits = _c.PExt_row(r_row, q, ebar)
        h_A_bytes      = _n.pack_bits(h_bits)   # HINT_BYTES = 32
        k_bits_packed  = _n.pack_bits(k_bits)   # 32 bytes

        # K_A = KDF("NAIBI-KDF" ‖ k_bits ‖ ū_A ‖ pkB)
        ss = _n.KDF(k_bits_packed + u_hat_bytes + pkb_bytes, length=ss_len)

        # M1 = ū_A ‖ h_A
        m1 = u_hat_bytes + h_A_bytes

        # ── Checks ──────────────────────────────────────────────────
        ok = True
        ok &= _check(errors, count, "PKb",       pkb_bytes, entry["PKb"])
        if not _check(errors, count, "SKb", skb_bytes, entry["SKb"]):
            ok = False
            ns = len(s_packed); npk = len(pkb_bytes)
            if s_packed    != entry["SKb"][:ns]:
                errors.append("    → pack_s differs")
            elif pkb_bytes != entry["SKb"][ns:ns+npk]:
                errors.append("    → pk differs")
            elif h_pkb     != entry["SKb"][ns+npk:ns+npk+32]:
                errors.append("    → H(pk) differs")
            else:
                errors.append("    → z differs")
        ok &= _check(errors, count, "M1",        m1, entry["M1"])
        ok &= _check(errors, count, "Pass1_Sta", ss, entry["Pass1_Sta"])
        ok &= _check(errors, count, "SS",        ss, entry["SS"])

        status = "OK" if ok else "FAIL"
        print(f"  Count={count}: {status}  SS={ss.hex()[:16]}…")

    return errors


# ─────────────────────────────────────────────────────────────────────
# Full KEX (NI-DH-ES) KAT validator  —  Algorithm 4
# ─────────────────────────────────────────────────────────────────────

def validate_kex_full(level: str, kat_path: str):
    """Validate NI-DH-ES KEX KAT vectors for the full k×k matrix variant.

    Algorithm 4 replay (one-pass, no FO transform):
      B: (pkB, skB) = KeyGen()                         [kex_init_b]
      A: coins <- DRNG(32)
         expand_coins(coins):
           s' = sample_secret(coins, nonce=0)
           E' = sample_error_matrix(coins, nonce0=k)       # k×k
           E''= sample_error_matrix(coins, nonce0=k+k²)    # k×k
           ebar = sample_ebar_matrix(coins, nonce=k+2k²)   # k×k×n
         ū_A      = Compress(A·ρ(s') + E', d_u)
         r_A      = T'_B·ρ(s') + E''
         h_A, k_A = PExt_mat(r_A; ebar)
         K_A      = KDF(k_A ‖ ū_A ‖ pkB)   [kex_generate_pass1_msg_a]
         M1       = ū_A ‖ h_A
    """
    _n.set_backend("sm3")
    p = _n.PARAMS[level]
    k, n, q, eta = p["k"], p["n"], p["q"], p["eta"]
    _, z_len, _, ss_len, _ = _level_params(level)

    entries   = _parse_kex_kat(kat_path)
    drng_seed = DRNG(seed=FIXED_NONCE)
    errors    = []

    for entry in entries:
        count = entry["Count"]

        seed64 = _drng(drng_seed, 64)
        if seed64 != entry["Seed"]:
            errors.append(f"  Count={count}: outer Seed mismatch — DRNG replay broken")
            break

        drng = DRNG(seed=seed64)

        # ── B's key generation (kex_init_b → naibi_kem_keygen) ──────
        seedA  = _drng(drng, 32)
        s_seed = _drng(drng, 32)
        e_seed = _drng(drng, 32)

        setup        = _n.Setup(level, seed_A=seedA)
        t_coeffs, s  = _n.naibi_keygen(setup, s_seed=s_seed, e_seed=e_seed)

        z = _drng(drng, z_len)

        pkb_bytes = setup.seed_A + _n.pack_dbits(t_coeffs, setup.d_t)
        h_pkb     = _n.H(pkb_bytes)
        s_packed  = _pack_s(s, n, k, q)
        skb_bytes = s_packed + pkb_bytes + h_pkb + z

        # ── A's pass 1: expand_coins → Algorithm 4 DH ───────────────
        coins = _drng(drng, 32)

        # expand_coins nonce scheme (matches C expand_coins for FULL):
        #   nonces 0..k-1          → s'
        #   nonces k..k+k²-1       → E'  (k×k error matrix)
        #   nonces k+k²..k+2k²-1  → E'' (k×k reconciliation error)
        #   nonce  k+2k²           → ebar (k×k×n doubling bits)
        sp   = _n.sample_secret(coins, 0, n, eta, q, k)
        E_prime = _n.sample_error_matrix(coins, k, n, eta, q, k)
        E_pp    = _n.sample_error_matrix(coins, k + k*k, n, eta, q, k)
        ebar    = _n._sample_ebar_matrix(coins, k + 2*k*k, k, n)

        # ū_A = Compress(A·ρ(s') + E', d_u)
        u           = _n.mat_add(_n.mat_mul(setup.A, _n.rho_k(sp, q), q), E_prime, q)
        u_hat_bytes = _n.pack_dbits(_n.compress_mat(u, setup.d_u, q), setup.d_u)

        # r_A = T'_B·ρ(s') + E''
        t_B_prime = _n.decompress_mat(t_coeffs, setup.d_t, q, n, k)
        r_A       = _n.mat_add(_n.mat_mul(t_B_prime, _n.rho_k(sp, q), q), E_pp, q)

        # (h_A, k_A) = PExt_mat(r_A; ebar)
        h_bits, k_bits = _n.PExt_mat(r_A, q, ebar)
        h_A_bytes      = _n.pack_bits(h_bits)   # HINT_BYTES = k²·n/8
        k_bits_packed  = _n.pack_bits(k_bits)   # HINT_BYTES

        # K_A = KDF("NAIBI-KDF" ‖ k_bits ‖ ū_A ‖ pkB)
        ss = _n.KDF(k_bits_packed + u_hat_bytes + pkb_bytes, length=ss_len)

        # M1 = ū_A ‖ h_A
        m1 = u_hat_bytes + h_A_bytes

        # ── Checks ──────────────────────────────────────────────────
        ok = True
        ok &= _check(errors, count, "PKb",       pkb_bytes, entry["PKb"])
        if not _check(errors, count, "SKb", skb_bytes, entry["SKb"]):
            ok = False
            ns = len(s_packed); npk = len(pkb_bytes)
            if s_packed    != entry["SKb"][:ns]:
                errors.append("    → pack_s differs")
            elif pkb_bytes != entry["SKb"][ns:ns+npk]:
                errors.append("    → pk differs")
            elif h_pkb     != entry["SKb"][ns+npk:ns+npk+32]:
                errors.append("    → H(pk) differs")
            else:
                errors.append("    → z differs")
        ok &= _check(errors, count, "M1",        m1, entry["M1"])
        ok &= _check(errors, count, "Pass1_Sta", ss, entry["Pass1_Sta"])
        ok &= _check(errors, count, "SS",        ss, entry["SS"])

        status = "OK" if ok else "FAIL"
        print(f"  Count={count}: {status}  SS={ss.hex()[:16]}…")

    return errors


# ─────────────────────────────────────────────────────────────────────
# KAT file paths
# ─────────────────────────────────────────────────────────────────────

_SUITE = os.path.normpath(os.path.join(_HERE, ".."))

_COMPACT_KATS = {
    "NGCC-128": "NAIBI_KEM_COMPACT/Test_Vectors/KAT_KEM_NAIBI_COMPACT_128.txt",
    "NGCC-256": "NAIBI_KEM_COMPACT/Test_Vectors/KAT_KEM_NAIBI_COMPACT_256.txt",
    "NGCC-512": "NAIBI_KEM_COMPACT/Test_Vectors/KAT_KEM_NAIBI_COMPACT_512.txt",
}

_FULL_KATS = {
    "NGCC-128": "NAIBI_KEM_FULL/Test_Vectors/KAT_KEM_NAIBI_FULL_128.txt",
    "NGCC-256": "NAIBI_KEM_FULL/Test_Vectors/KAT_KEM_NAIBI_FULL_256.txt",
    "NGCC-512": "NAIBI_KEM_FULL/Test_Vectors/KAT_KEM_NAIBI_FULL_512.txt",
}

_KEX_COMPACT_KATS = {
    "NGCC-128": "NAIBI_KEX_COMPACT/Test_Vectors/KAT_KEX_NAIBI_COMPACT_128.txt",
    "NGCC-256": "NAIBI_KEX_COMPACT/Test_Vectors/KAT_KEX_NAIBI_COMPACT_256.txt",
    "NGCC-512": "NAIBI_KEX_COMPACT/Test_Vectors/KAT_KEX_NAIBI_COMPACT_512.txt",
}

_KEX_FULL_KATS = {
    "NGCC-128": "NAIBI_KEX_FULL/Test_Vectors/KAT_KEX_NAIBI_FULL_128.txt",
    "NGCC-256": "NAIBI_KEX_FULL/Test_Vectors/KAT_KEX_NAIBI_FULL_256.txt",
    "NGCC-512": "NAIBI_KEX_FULL/Test_Vectors/KAT_KEX_NAIBI_FULL_512.txt",
}


def main():
    mode = sys.argv[1].lower() if len(sys.argv) > 1 else "all"
    all_errors = []

    if mode in ("compact", "all"):
        print("=== NAIBI-compact KEM KAT ===")
        for level, rel in _COMPACT_KATS.items():
            path = os.path.join(_SUITE, rel)
            print(f"\n[{level}]  {os.path.basename(path)}")
            all_errors += validate_compact(level, path)

    if mode in ("full", "all"):
        print("\n=== NAIBI-full KEM KAT ===")
        for level, rel in _FULL_KATS.items():
            path = os.path.join(_SUITE, rel)
            print(f"\n[{level}]  {os.path.basename(path)}")
            all_errors += validate_full(level, path)

    if mode in ("kex", "kex_compact", "all"):
        print("\n=== NAIBI-compact KEX (NI-DH-ES) KAT ===")
        for level, rel in _KEX_COMPACT_KATS.items():
            path = os.path.join(_SUITE, rel)
            print(f"\n[{level}]  {os.path.basename(path)}")
            all_errors += validate_kex_compact(level, path)

    if mode in ("kex", "kex_full", "all"):
        print("\n=== NAIBI-full KEX (NI-DH-ES) KAT ===")
        for level, rel in _KEX_FULL_KATS.items():
            path = os.path.join(_SUITE, rel)
            print(f"\n[{level}]  {os.path.basename(path)}")
            all_errors += validate_kex_full(level, path)

    if all_errors:
        print("\nFAILURES:")
        for e in all_errors:
            print(e)
        sys.exit(1)
    else:
        print("\nAll KAT vectors passed.")


if __name__ == "__main__":
    main()
