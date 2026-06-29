# NAIBI-KEM (Full)

IND-CCA2 key encapsulation mechanism — **full (k×k matrix) variant**.

The full variant publishes the complete k×k matrix product as the public key
and transmits the complete k×k ciphertext vector, providing the widest security
margin. The compact one-row variant is in [`../NAIBI_KEM_COMPACT`](../NAIBI_KEM_COMPACT).

```
pk = seed_A  ||  Compress(t = A·ρ(s) + ρ(e), d_t)      (k² polys, d_t bits/coef)
sk = pack(s) ||  pk  ||  H(pk)  ||  z                   (z: 32-byte implicit-rejection secret)
ct = Compress(u, d_u)  ||  c(32 B)  ||  pack(h)         (k² polys + k²n hint bits)
ss = KDF(K̄ || H(ct))   with (K̄, r) = G(m || H(pk)), re-enc check
```

Hash suite: SHA3-256 (`H`), SHA3-512 (`G`), SHAKE-256 (`KDF`), SHAKE-128 (`XOF`).

## Parameter sets

| Instance  | k | n | q | d_t | d_u | \|pk\| (B) | \|sk\| (B) | \|ct\| (B) | NGCC security |
|---|---|---|---|---|---|---|---|---|---|
| NAIBI-I   | 2 | 512  | 19457 | 11 | 11 |  2848 |  3168 |  3104 | NGCC-128 |
| NAIBI-V   | 2 | 1024 | 40961 | 12 | 12 |  6176 |  6752 |  6688 | NGCC-256 |
| NAIBI-VII | 2 | 2048 | 40961 | 13 | 13 | 13344 | 14464 | 14400 | NGCC-512 |

All sizes verified against the implementation's self-reported lengths (`kem_get_*_len_bytes()`).  
Common: α=3, η=1. Shared secret: 32 bytes (NGCC-128/256), 64 bytes (NGCC-512).

## Directory layout

```
NAIBI_KEM_FULL/
├── Implementations/
│   ├── Reference_Implementation/
│   │   ├── NAIBI_FULL_128/   ← NAIBI-I   (NAIBI_LEVEL=1)
│   │   ├── NAIBI_FULL_256/   ← NAIBI-V   (NAIBI_LEVEL=5)
│   │   └── NAIBI_FULL_512/   ← NAIBI-VII (NAIBI_LEVEL=7)
│   ├── Optimized_Implementation/   ← AVX2 (same three instances)
│   ├── Additional_Implementation/
│   └── README
├── Test_Vectors/
│   ├── KAT_KEM_NAIBI_FULL_128.txt
│   ├── KAT_KEM_NAIBI_FULL_256.txt
│   └── KAT_KEM_NAIBI_FULL_512.txt
├── Self_Assessment/
└── Supporting_Documentation/
```

## Build & test

```sh
# Example: NAIBI-I (NGCC-128)
cd Implementations/Reference_Implementation/NAIBI_FULL_128

make            # builds naibikem_test and kat_kem
make test       # 50 round-trip trials + implicit rejection + reproducibility
make kat        # generates ../../../Test_Vectors/KAT_KEM_NAIBI_FULL_128.txt

make clean
```

Replace `NAIBI_FULL_128` with `NAIBI_FULL_256` or `NAIBI_FULL_512` for the
other parameter sets.

## NTT

Polynomial products use a portable 16-bit Montgomery negacyclic NTT
(`ntt_inline.h`, C99) — numerically identical to schoolbook multiplication.
Montgomery constants per level:

| Level | n | q | PSI |
|---|---|---|---|
| 1 (NAIBI-I)   | 512  | 19457 | 5  |
| 5 (NAIBI-V)   | 1024 | 40961 | 32 |
| 7 (NAIBI-512) | 2048 | 40961 | 28 |

An AVX2-optimised implementation belongs in `Optimized_Implementation/`.

## Security

All three moduli satisfy q ≡ 1 (mod 2n), placing the scheme in the standard
negacyclic MLWE setting.  Security estimates follow from the Core-SVP analysis
of the underlying rank-k MLWE instance; see
[../Newcode/lattice_estimator_naibi.py](../Newcode/lattice_estimator_naibi.py).
