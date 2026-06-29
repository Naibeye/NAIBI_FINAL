# NAIBI-compact-KEX (NI-DH-ES)

**Non-interactive ephemeral-static one-pass key exchange** — **compact (one-row) variant**.

NAIBI-compact-KEX is the NI-DH-ES (Algorithm 4 of the specification): B holds a
static long-term key pair; A is an anonymous ephemeral initiator. A computes the
one-row DH product with B's public key, extracts the Peikert hint, and sends
`(ū_A, h_A)` as the sole message. B recovers the shared key bits via PRec. No
reply from B is needed.

```
A (initiator, ephemeral)                        B (responder, static long-term)
------------------------                        --------------------------------
                                                (pk_B, sk_B) = KeyGen()   [once]

coins ← random(COINS_LEN)
(s', e', e'', ebar) ← expand_coins(coins)
ū_A = Compress(a^T[0]·ρ(s') + e',  d_u)
r_A = τ'_B·ρ(s') + e''          [DH product with B's one-row static pk]
(h_A, k_A) = PExt(r_A; ebar)    [A emits the Peikert hint]
K_A = XOF("NAIBI-KDF"||k_A||ū_A||pk_B)
m1 = (ū_A, h_A)   ------ m1 (U_ROW_BYTES + HINT_BYTES) ------>
                                                u'_A = Decompress(ū_A, d_u)
                                                r_B = u'_A·ρ(s_B)
                                                k_B = PRec(r_B, h_A)
                                                K_B = XOF("NAIBI-KDF"||k_B||ū_A||pk_B)

K_A == K_B  (shared secret, SS_LEN bytes)
```

**Why the ephemeral party emits the hint:** in the ES setting B's secret `s_B` is
reused across sessions. If B emitted the hint on `u'_A·ρ(s_B)`, an active
initiator could inject malformed `ū_A` to recover `s_B` coefficient by coefficient
(key-mismatch attack). With A (ephemeral) emitting the hint on
`τ'_B·ρ(s')`, the reconciled secret `s'` is fresh per session and erased afterwards,
so no per-session leakage of `s_B` accumulates.

State buffer: `sta` = A's derived shared secret `K_A` (stored until `kex_derive_ss_a`
is called). B has no state (`stb_len = 0`).

The underlying KEM key format and parameters are shared with
[`../NAIBI_KEM_COMPACT`](../NAIBI_KEM_COMPACT). Hash suite: SHA3-256 (`H`),
SHA3-512 (`G`), SHAKE-256 (`KDF`), SHAKE-128 (`XOF`) — instantiated by the ICCS
SM3-based placeholders.

## Parameter sets

| Instance              | k | n | q | passes | \|pk_B\| (B) | \|sk_B\| (B) | \|m1\| (B) | \|sta\| (B) | \|ss\| (B) | NGCC security |
|---|---|---|---|---|---|---|---|---|---|---|
| NAIBI-KEX-compact-I   | 2 | 512  | 19457 | **1** | 1440 | 1760 | 1472 | 32 | 32 | NGCC-128 |
| NAIBI-KEX-compact-V   | 2 | 1024 | 40961 | **1** | 3104 | 3680 | 3136 | 32 | 32 | NGCC-256 |
| NAIBI-KEX-compact-512 | 2 | 2048 | 40961 | **1** | 6688 | 7808 | 6752 | 64 | 64 | NGCC-512 |

`m1 = ū_A || h_A = U_ROW_BYTES + HINT_BYTES`. `pk_B`/`sk_B` distributed once via PKI.
Sizes from `kex_get_*_len_bytes()`. Common: α=3, η=1.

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
make test       # NI-DH-ES round-trip self-test + reproducibility
make kat        # generates ../../../Test_Vectors/KAT_KEX_NAIBI_COMPACT_128.txt
make bench      # performance self-assessment + JSON

make clean
```

Replace `NAIBI_COMPACT_128` with `NAIBI_COMPACT_256` or `NAIBI_COMPACT_512` for
the other parameter sets, and `Reference_Implementation` with
`Optimized_Implementation` for the optimized build. Both builds are functionally
identical and produce **byte-for-byte identical KAT vectors**.

## API

The ICCS KEX programming interface (`KEX_AlgorithmInstance.h`):

| Function | Description |
|---|---|
| `kex_get_passes_num()` | Returns **1** (one-pass) |
| `kex_get_pk_len_bytes()` | B's static long-term public key size |
| `kex_get_sk_len_bytes()` | B's static long-term secret key size |
| `kex_get_sta_len_bytes()` | A's state = `SS_LEN` (stores `K_A`) |
| `kex_get_stb_len_bytes()` | Returns 0 (B has no state) |
| `kex_get_total_msg_len_bytes()` | `U_ROW_BYTES + HINT_BYTES` (= `\|m1\|`) |
| `kex_init_a` | A is anonymous: sets all lengths to 0 |
| `kex_init_b` | B calls `KeyGen()` to produce `(pk_B, sk_B)` |
| `kex_generate_pass1_msg_a` | A: expand coins → ū_A, PExt → h_A, KDF → K_A; m1 = (ū_A, h_A); **protocol done** |
| `kex_generate_pass2_msg_b` | No-op stub |
| `kex_generate_pass3_msg_a` | No-op stub |
| `kex_derive_ss_a` | A copies K_A from `sta` |
| `kex_derive_ss_b` | B: decompress u'_A, PRec(u'_A·ρ(s_B), h_A) → k_B, KDF → K_B |

## NTT

Polynomial products use the same portable 16-bit Montgomery negacyclic NTT as
the KEM (`ntt_inline.h`, C99; `ntt_avx2.h` for AVX2) — numerically identical to
schoolbook multiplication.

## Security

NAIBI-compact-KEX (NI-DH-ES) security reduces to sRLWEAα (one-sample for the
ephemeral DH product, multi-sample for the long-term DH product viewed via
structured MLWE). B is implicitly authenticated through the hardness of recovering
`s_B` from the long-term DH product. The corrected hint direction (ephemeral
party emits) eliminates key-mismatch attacks on `s_B`; see the supporting
documentation, Algorithm 4 and Theorem ES-DH.
