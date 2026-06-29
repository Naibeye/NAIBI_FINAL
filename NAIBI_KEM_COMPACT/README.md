# NAIBI-compact-KEM

IND-CCA2 key encapsulation mechanism — **compact (one-row) variant**.

In the compact variant only **row 0** of the public matrix product is published
as the public key (`τ̂ = row_0(t)`) and only row 0 of the ciphertext vector
(`u[0,:]`) is transmitted, halving the bandwidth relative to the full scheme
while keeping the same FO⊥ security reduction.

```
pk = seed_A  ||  Compress(τ̂ = row_0(A·ρ(s) + ρ(e)), d_t)     (k polys, d_t bits/coef)
sk = pack(s) ||  pk  ||  H(pk)  ||  z                          (z: 32-byte implicit-rejection secret)
ct = Compress(u[0,:], d_u)  ||  c(32 B)  ||  pack(h)          (k polys + 256 hint bits)
ss = KDF(K̄ || H(ct))        with (K̄, r) = G(m || H(pk)), re-enc check
```

Hash suite: SHA3-256 (`H`), SHA3-512 (`G`), SHAKE-256 (`KDF`), SHAKE-128 (`XOF`).

## Parameter sets

| Instance | k | n | q | d_t | d_u | \|pk\| (B) | \|sk\| (B) | \|ct\| (B) | NGCC security |
|---|---|---|---|---|---|---|---|---|---|
| NAIBI-compact-I   | 2 | 512  | 19457 | 11 | 11 | 1440 | 1760 | 1472 | NGCC-128 |
| NAIBI-compact-V   | 2 | 1024 | 40961 | 12 | 12 | 3104 | 3680 | 3136 | NGCC-256 |
| NAIBI-compact-512 | 2 | 2048 | 40961 | 13 | 13 | 6688 | 7808 | 6752 | NGCC-512 |

All sizes verified against the implementation's self-reported lengths (`kem_get_*_len_bytes()`).  
Common: α=3, η=1, shared secret = 32 bytes.

## Directory layout

```
NAIBI_KEM_COMPACT/
├── Implementations/
│   ├── Reference_Implementation/
│   │   ├── NAIBI_COMPACT_128/   ← NAIBI-compact-I   (NAIBI_LEVEL=1)
│   │   ├── NAIBI_COMPACT_256/   ← NAIBI-compact-V   (NAIBI_LEVEL=5)
│   │   └── NAIBI_COMPACT_512/   ← NAIBI-compact-512 (NAIBI_LEVEL=7)
│   ├── Optimized_Implementation/   ← AVX2 (same three instances)
│   ├── Additional_Implementation/
│   └── README
├── Test_Vectors/
│   ├── KAT_KEM_NAIBI_COMPACT_128.txt
│   ├── KAT_KEM_NAIBI_COMPACT_256.txt
│   └── KAT_KEM_NAIBI_COMPACT_512.txt
├── Self_Assessment/
└── Supporting_Documentation/
```

## Build & test

```sh
# Example: NAIBI-compact-I (NGCC-128)
cd Implementations/Reference_Implementation/NAIBI_COMPACT_128

make            # builds naibikem_test and kat_kem
make test       # 50 round-trip trials + implicit rejection + reproducibility
make kat        # generates ../../../Test_Vectors/KAT_KEM_NAIBI_COMPACT_128.txt

make clean
```

Replace `NAIBI_COMPACT_128` with `NAIBI_COMPACT_256` or `NAIBI_COMPACT_512` for the
other parameter sets.

## NTT

Polynomial products use a portable 16-bit Montgomery negacyclic NTT
(`ntt_inline.h`, C99) — numerically identical to schoolbook multiplication.
Montgomery constants per level:

| Level | n | q | PSI |
|---|---|---|---|
| 1 (NAIBI-compact-I)   | 512  | 19457 | 5  |
| 5 (NAIBI-compact-V)   | 1024 | 40961 | 32 |
| 7 (NAIBI-compact-512) | 2048 | 40961 | 28 |

An AVX2-optimised implementation belongs in `Optimized_Implementation/`.

## Security

All three moduli satisfy q ≡ 1 (mod 2n), placing the scheme in the standard
negacyclic MLWE setting.  Security estimates follow from the Core-SVP analysis
of the underlying rank-k MLWE instance; see
[../Newcode/lattice_estimator_naibi.py](../Newcode/lattice_estimator_naibi.py).
