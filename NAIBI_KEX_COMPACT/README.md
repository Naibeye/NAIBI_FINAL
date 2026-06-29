# NAIBI-compact-KEX

Unauthenticated, **ephemeral two-pass key exchange** built on the IND-CCA2
NAIBI-compact-KEM — **compact (one-row) variant**.

NAIBI-compact-KEX is the standard KEM-to-KEX construction. The key pair is fresh
per session (forward secrecy) and there are no long-term keys, so
`kex_get_pk_len_bytes() == kex_get_sk_len_bytes() == 0`. The underlying KEM
publishes only row 0 of the public matrix product and transmits only row 0 of
the ciphertext vector, roughly halving the bandwidth versus
[`../NAIBI_KEX_FULL`](../NAIBI_KEX_FULL) at the same security level.

```
A (initiator)                                   B (responder)
-------------                                   -------------
(epk, esk) = KEM.KeyGen()
m1 = epk                  ------ m1 (epk) ----->
                                                (ct, ss) = KEM.Encaps(epk)
                          <----- m2 (ct) ------  m2 = ct,  ss_B = ss
ss_A = KEM.Decaps(esk, ct)

ss_A == ss_B  (32-byte shared secret)
```

State buffers: `sta` = ephemeral KEM secret key (initiator), `stb` = derived
shared secret (responder).

The underlying KEM is unchanged from
[`../NAIBI_KEM_COMPACT`](../NAIBI_KEM_COMPACT): one-row NAIBI-PKE-OTP
(hashed-ElGamal OTP with Peikert randomized doubling/reconciliation) wrapped in
FO⊥ with implicit rejection. Hash suite: SHA3-256 (`H`), SHA3-512 (`G`),
SHAKE-256 (`KDF`), SHAKE-128 (`XOF`) — instantiated by the ICCS SM3-based
placeholders.

## Parameter sets

| Instance              | k | n | q | passes | \|m1\| (B) | \|m2\| (B) | \|sta\| (B) | \|ss\| (B) | NGCC security |
|---|---|---|---|---|---|---|---|---|---|
| NAIBI-KEX-compact-I   | 2 | 512  | 19457 | 2 | 1440 | 1472 | 1760 | 32 | NGCC-128 |
| NAIBI-KEX-compact-V   | 2 | 1024 | 40961 | 2 | 3104 | 3136 | 3680 | 32 | NGCC-256 |
| NAIBI-KEX-compact-512 | 2 | 2048 | 40961 | 2 | 6688 | 6752 | 7808 | 64 | NGCC-512 |

`m1` = ephemeral public key, `m2` = ciphertext, `sta` = ephemeral KEM secret
key, `stb` = `ss`. Sizes are the implementation's self-reported lengths.
Common: α=3, η=1. Shared secret: 32 bytes (NGCC-128/256), 64 bytes (NGCC-512).

## Directory layout

```
NAIBI_KEX_COMPACT/
├── Implementations/
│   ├── Reference_Implementation/
│   │   ├── NAIBI_COMPACT_128/   ← NAIBI-KEX-compact-I    (NAIBI_LEVEL=1)
│   │   ├── NAIBI_COMPACT_256/   ← NAIBI-KEX-compact-V    (NAIBI_LEVEL=5)
│   │   └── NAIBI_COMPACT_512/   ← NAIBI-KEX-compact-512  (NAIBI_LEVEL=7)
│   ├── Optimized_Implementation/   ← AVX2 (same three instances)
│   ├── Additional_Implementation/
│   └── README
├── Test_Vectors/
│   ├── KAT_KEX_NAIBI_COMPACT_128.txt
│   ├── KAT_KEX_NAIBI_COMPACT_256.txt
│   └── KAT_KEX_NAIBI_COMPACT_512.txt
├── Self_Assessment/
│   ├── NAIBI_COMPACT_128/bench_NAIBI-KEX-compact-I.json
│   ├── NAIBI_COMPACT_256/bench_NAIBI-KEX-compact-V.json
│   └── NAIBI_COMPACT_512/bench_NAIBI-KEX-compact-512.json
└── Supporting_Documentation/
```

## Build & test

```sh
# Example: NAIBI-KEX-compact-I (NGCC-128)
cd Implementations/Reference_Implementation/NAIBI_COMPACT_128

make            # builds naibikex_test, kat_kex, bench_kex
make test       # full 2-pass exchange + ephemeral-key independence + reproducibility
make kat        # generates ../../../Test_Vectors/KAT_KEX_NAIBI_COMPACT_128.txt
make bench      # performance self-assessment + JSON

make clean
```

Replace `NAIBI_COMPACT_128` with `NAIBI_COMPACT_256` or `NAIBI_COMPACT_512` for
the other parameter sets, and `Reference_Implementation` with `Optimized_Implementation` for the optimized build. The
`Reference_Implementation` and `Optimized_Implementation` builds are functionally identical and produce
**byte-for-byte identical KAT vectors**.

## API

The ICCS KEX programming interface (`KEX_AlgorithmInstance.h`):
`kex_get_passes_num`, `kex_get_{pk,sk,sta,stb,ss,total_msg}_len_bytes`,
`kex_init_a` / `kex_init_b`, `kex_generate_pass1_msg_a` /
`kex_generate_pass2_msg_b`, and `kex_derive_ss_a` / `kex_derive_ss_b`. The
2-pass protocol leaves `kex_generate_pass3_msg_a` as an immediate-finish stub.

## NTT

Polynomial products use the same portable 16-bit Montgomery negacyclic NTT as
the KEM (`ntt_inline.h`, C99; `ntt_avx2.h` for AVX2) — numerically identical to
schoolbook multiplication.

## Security

NAIBI-compact-KEX inherits the IND-CCA2 security of NAIBI-compact-KEM and adds
forward secrecy through ephemeral key pairs. All three moduli satisfy
q ≡ 1 (mod 2n); security estimates follow from the Core-SVP analysis of the
underlying rank-k MLWE instance (see
[../Newcode/lattice_estimator_naibi.py](../Newcode/lattice_estimator_naibi.py)).
