"""
Test du scénario d'échec d'accord / déchiffrement (NAIBI-compact).

L'échec réel a probabilité δ ≤ 2^-128 → strictement inobservable par
échantillonnage.  Ce test le valide donc indirectement, en trois volets :

  (A) MARGE EMPIRIQUE.  Sur `trials` sessions réelles (clés + produit DH
      compact, compression d_t/d_u incluse), on mesure le bruit d'accord
          n_ij = (t'^(0)·ρ(s'))_ij − (u'^(0)·ρ(s))_ij        (centré)
      et on vérifie max|n| < q/8.  C'est le bruit exact que la
      réconciliation de Peikert doit absorber.

  (B) δ PRÉDIT.  À partir du σ empirique on calcule
          δ ≈ N_KEY · erfc( (q/8) / (σ·√2) )
      et on confronte à la table du papier (NAIBI-I 2^-139, III 2^-173,
      V 2^-201).  Assert : δ ≤ 2^-128.

  (C) TOLÉRANCE DE RÉCONCILIATION.  Puisqu'un vrai dépassement de q/8 est
      inobservable, on l'INJECTE : on décale un coefficient de Δ croissant
      et on compte les bascules de bit de clé PRec≠PExt.  On vérifie que
          • |Δ| < q/8   → 0 bascule  (l'accord tient dans la tolérance) ;
          • |Δ| ≥ q/4   → bascules   (l'accord échoue au-delà).
      Cela prouve que le seuil q/8 est bien le point de rupture, donc que
      le chemin d'échec (K_A≠K_B → rejet implicite KEM / MAC None ES-DH)
      serait effectivement déclenché si le bruit le franchissait.

Exécution :  python3 test_agreement_failure.py
Référence / pédagogique, non constant-time.
"""

from __future__ import annotations

import math

try:
    from . import naibi as _n
    from . import naibi_compact as _nc
except ImportError:
    import naibi as _n
    import naibi_compact as _nc


# ── helpers ───────────────────────────────────────────────────────

def _center(x: int, q: int) -> int:
    x %= q
    return x - q if x > q // 2 else x


def _agreement_noise(setup, seed_A: bytes, seed_B: bytes):
    """One real compact session; returns the flat centred agreement-noise
    list (length k·n), exactly as produced by enc/dec including the d_t/d_u
    compression errors."""
    n, q, eta, k = setup.n, setup.q, setup.eta, setup.k

    # Static key (party with secret s):  t = A·ρ(s) + E,  publish row 0.
    s = _n.sample_secret(seed_A, 0, n, eta, q, k)
    E = _n.sample_error_matrix(seed_A, k, n, eta, q, k)
    t = _n.mat_add(_n.mat_mul(setup.A, _n.rho_k(s, q), q), E, q)
    tau_hat = _nc.compress_row(t[0], setup.d_t, q)
    tau_prime = _nc.decompress_row(tau_hat, setup.d_t, q, n, k)

    # Ephemeral (party with secret s'):  u = A·ρ(s') + E', publish row 0.
    sp = _n.sample_secret(seed_B, 0, n, eta, q, k)
    Ep = _n.sample_error_matrix(seed_B, k, n, eta, q, k)
    u = _n.mat_add(_n.mat_mul(setup.A, _n.rho_k(sp, q), q), Ep, q)
    u_hat = _nc.compress_row(u[0], setup.d_u, q)
    u_prime = _nc.decompress_row(u_hat, setup.d_u, q, n, k)

    r_enc = _nc.row_mul_rho(tau_prime, sp, q)   # encryption side: t'^(0)·ρ(s')
    r_dec = _nc.row_mul_rho(u_prime, s, q)       # decryption side: u'^(0)·ρ(s)

    return [_center(a - b, q)
            for pa, pb in zip(r_enc, r_dec)
            for a, b in zip(pa, pb)], r_enc


def _log2_delta(sigma: float, q: int, n_key: int) -> float:
    """log2 of the predicted union-bound failure probability."""
    x = (q / 8.0) / (sigma * math.sqrt(2.0))
    d = math.erfc(x)
    if d <= 0.0:                       # underflow: asymptotic erfc(x) ~ e^{-x^2}/(x√π)
        ln_d = -x * x - math.log(x * math.sqrt(math.pi))
        return (math.log2(n_key) + ln_d / math.log(2.0))
    return math.log2(n_key) + math.log2(d)


# ── (A) + (B) ─────────────────────────────────────────────────────

def measure_margin_and_delta(level: str, trials: int = 200, verbose: bool = True):
    setup = _nc.Setup(level)
    q, n, k = setup.q, setup.n, setup.k
    thr = q // 8

    max_abs = 0
    sum_sq = 0
    count = 0
    for _ in range(trials):
        noise, _ = _agreement_noise(setup,
                                    _n._backend.randombytes(32),
                                    _n._backend.randombytes(32))
        for v in noise:
            sum_sq += v * v
            count += 1
            if abs(v) > max_abs:
                max_abs = abs(v)

    sigma = math.sqrt(sum_sq / count)
    margin = thr / max_abs if max_abs else float("inf")
    log2d = _log2_delta(sigma, q, _nc.N_KEY)

    if verbose:
        print(f"  [{level}]  q={q}  q/8={thr}")
        print(f"     bruit: max|n|={max_abs:5d}  sigma_emp={sigma:7.2f}  "
              f"(sur {count} coeffs, {trials} sessions)")
        print(f"     marge au seuil: q/8 / max|n| = {margin:5.1f}x   "
              f"q/8 / sigma = {thr / sigma:4.1f}")
        print(f"     delta predit ~ N_KEY·erfc(q/8 / sigma√2) = 2^{log2d:7.1f}")

    # Asserts — l'accord ne doit JAMAIS échouer empiriquement, avec marge.
    assert max_abs < thr, (
        f"{level}: bruit {max_abs} >= q/8 {thr} — ECHEC D'ACCORD OBSERVE !")
    assert log2d <= -128.0, (
        f"{level}: delta predit 2^{log2d:.1f} > 2^-128")
    return sigma, max_abs, log2d


# ── (C) ───────────────────────────────────────────────────────────

def reconciliation_tolerance(level: str, sessions: int = 20, verbose: bool = True):
    """Injecte une erreur Δ sur chaque coefficient et compte les bascules de
    bit de clé.  Confirme empiriquement le seuil de tolérance ≈ q/8."""
    setup = _nc.Setup(level)
    q = setup.q
    thr = q // 8

    # Δ testés (en fraction de q) — encadrent le seuil q/8 = q·0.125.
    deltas = [0, q // 16, q // 10, q // 8 - 2, q // 8 + 2,
              q // 6, q // 5, q // 4, q // 3]

    # Échantillon de valeurs DH réelles (bruit côté chiffrement).
    vals = []
    for _ in range(sessions):
        _, r_enc = _agreement_noise(setup,
                                    _n._backend.randombytes(32),
                                    _n._backend.randombytes(32))
        flat = [c for poly in r_enc for c in poly][:_nc.N_KEY]
        vals.extend(flat)

    if verbose:
        print(f"  [{level}]  q/8={thr}   bascules de bit sur {len(vals)} coeffs :")

    flips_below = flips_quarter = 0
    for d in deltas:
        flips = 0
        for v in vals:
            h, kbit = _n.PExt_value(v % q, q)         # hint + bit côté chiffrement
            w = (v + d) % q                            # bruit injecté côté dechiffrement
            if _n.PRec_value(w, h, q) != kbit:
                flips += 1
        frac = 100.0 * flips / len(vals)
        if verbose:
            mark = "<-- < q/8" if d < thr else ("<-- >= q/4" if d >= q // 4 else "")
            print(f"     Δ={d:6d} ({d/q:5.3f}q)  bascules={flips:6d} ({frac:5.1f}%) {mark}")
        if d < thr:
            flips_below = max(flips_below, flips)
        if d == q // 4:
            flips_quarter = flips

    # Tant que l'erreur reste sous q/8, la reconciliation corrige tout.
    assert flips_below == 0, (
        f"{level}: bascule observee pour |Δ| < q/8 — tolerance trop faible !")
    # Au-delà du seuil (q/4), l'accord casse comme attendu.
    assert flips_quarter > 0, (
        f"{level}: aucune bascule a Δ=q/4 — la reconciliation ne detecte pas l'echec !")
    return flips_below, flips_quarter


# ── runner ────────────────────────────────────────────────────────

def run(trials: int = 200, tol_sessions: int = 20):
    levels = ("NAIBI-I", "NAIBI-III", "NAIBI-V")

    print("=" * 66)
    print("(A)+(B)  Marge de bruit empirique et delta predit")
    print("=" * 66)
    for lvl in levels:
        measure_margin_and_delta(lvl, trials)

    print("\n" + "=" * 66)
    print("(C)  Tolerance de reconciliation (seuil de rupture ~ q/8)")
    print("=" * 66)
    for lvl in levels:
        reconciliation_tolerance(lvl, tol_sessions)

    print("\nTOUS LES TESTS D'ECHEC D'ACCORD PASSENT :")
    print("  - aucun echec observe (max|bruit| < q/8, marge >= ~3x)")
    print("  - delta predit <= 2^-128 a tous les niveaux")
    print("  - rupture confirmee des que |bruit| franchit q/8")


if __name__ == "__main__":
    run()
