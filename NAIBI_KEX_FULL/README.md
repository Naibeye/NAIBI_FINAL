# NAIBI-KEX (Full, NI-DH-ES)

**Non-interactive ephemeral-static one-pass key exchange** — **full (k×k matrix) variant**.

NAIBI-KEX is the NI-DH-ES (Algorithm 4 of the specification): B holds a static
long-term key pair; A is an anonymous ephemeral initiator. A computes the full
matrix DH product with B's public key, extracts the Peikert hint, and sends
`(Ū_A, H_A)` as the sole message. B recovers the shared key bits via PRec. No
reply from B is needed.

```
A (initiator, ephemeral)                        B (responder, static long-term)
------------------------                        --------------------------------
                                                (pk_B, sk_B) = KeyGen()   [once]

coins ← random(COINS_LEN)
(s', E', E'', Ebar) ← expand_coins(coins)
Ū_A = Compress(A·ρ(s') + E',  d_u)
R_A = T'_B·ρ(s') + E''         [DH product with B's static pk matrix]
(H_A, k_A) = PExt(R_A; Ebar)   [A emits the Peikert hint]
K_A = XOF("NAIBI-KDF"||k_A||Ū_A||pk_B)
m1 = (Ū_A, H_A)   ------ m1 (U_BYTES + HINT_BYTES) ------>
                                                U'_A = Decompress(Ū_A, d_u)
                                                R_B = U'_A·ρ(s_B)
                                                k_B = PRec(R_B, H_A)
                                                K_B = XOF("NAIBI-KDF"||k_B||Ū_A||pk_B)

K_A == K_B  (shared secret, SS_LEN bytes)
```

**Why the ephemeral party emits the hint:** in the ES setting B's secret `s_B` is
reused across sessions. If B emitted the hint on `U'_A·ρ(s_B)`, an active
initiator could inject malformed `Ū_A` to recover `s_B` coefficient by coefficient
(key-mismatch attack). With A (ephemeral) emitting the hint on
`T'_B·ρ(s')`, the reconciled secret `s'` is fresh per session and erased afterwards,
so no per-session leakage of `s_B` accumulates.

State buffer: `sta` = A's derived shared secret `K_A` (stored until `kex_derive_ss_a`
is called). B has no state (`stb_len = 0`).

The underlying KEM key format and parameters are shared with
[`../NAIBI_KEM_FULL`](../NAIBI_KEM_FULL). Hash suite: SHA3-256 (`H`),
SHA3-512 (`G`), SHAKE-256 (`KDF`), SHAKE-128 (`XOF`) — instantiated by the ICCS
SM3-based placeholders.

## Parameter sets

| Instance       | k | n | q | passes | \|pk_B\| (B) | \|sk_B\| (B) | \|m1\| (B) | \|sta\| (B) | \|ss\| (B) | NGCC security |
|---|---|---|---|---|---|---|---|---|---|---|
| NAIBI-KEX-I    | 2 | 512  | 19457 | **1** |  2848 |  3168 |  3104 | 32 | 32 | NGCC-128 |
| NAIBI-KEX-V    | 2 | 1024 | 40961 | **1** |  6176 |  6752 |  6688 | 32 | 32 | NGCC-256 |
| NAIBI-KEX-VII  | 2 | 2048 | 40961 | **1** | 13344 | 14464 | 14400 | 64 | 64 | NGCC-512 |

`m1 = Ū_A || H_A = U_BYTES + HINT_BYTES`. `pk_B`/`sk_B` distributed once via PKI.
Sizes from `kex_get_*_len_bytes()`. Common: α=3, η=1. Shared secret: 32 B (NGCC-128/256), 64 B (NGCC-512).

## Directory layout

```
NAIBI_KEX_FULL/
├── Implementations/
│   ├── Reference_Implementation/
│   │   ├── NAIBI_FULL_128/   ← NAIBI-KEX-I    (NAIBI_LEVEL=1)
│   │   ├── NAIBI_FULL_256/   ← NAIBI-KEX-V    (NAIBI_LEVEL=5)
│   │   └── NAIBI_FULL_512/   ← NAIBI-KEX-VII  (NAIBI_LEVEL=7)
│   ├── Optimized_Implementation/   ← AVX2 (same three instances)
│   ├── Additional_Implementation/
│   └── README
├── Test_Vectors/
│   ├── KAT_KEX_NAIBI_FULL_128.txt
│   ├── KAT_KEX_NAIBI_FULL_256.txt
│   └── KAT_KEX_NAIBI_FULL_512.txt
├── Self_Assessment/
│   ├── NAIBI_FULL_128/bench_NAIBI-KEX-I.json
│   ├── NAIBI_FULL_256/bench_NAIBI-KEX-V.json
│   └── NAIBI_FULL_512/bench_NAIBI-KEX-VII.json
└── Supporting_Documentation/
```

## Build & test

```sh
# Example: NAIBI-KEX-I (NGCC-128)
cd Implementations/Reference_Implementation/NAIBI_FULL_128

make            # builds naibikex_test, kat_kex, bench_kex
make test       # NI-DH-ES round-trip self-test + reproducibility
make kat        # generates ../../../Test_Vectors/KAT_KEX_NAIBI_FULL_128.txt
make bench      # performance self-assessment + JSON

make clean
```

Replace `NAIBI_FULL_128` with `NAIBI_FULL_256` or `NAIBI_FULL_512` for the other
parameter sets, and `Reference_Implementation` with `Optimized_Implementation`
for the optimized build. Both builds are functionally identical and produce
**byte-for-byte identical KAT vectors**.

## API

The ICCS KEX programming interface (`KEX_AlgorithmInstance.h`):

| Function | Description |
|---|---|
| `kex_get_passes_num()` | Returns **1** (one-pass) |
| `kex_get_pk_len_bytes()` | B's static long-term public key size |
| `kex_get_sk_len_bytes()` | B's static long-term secret key size |
| `kex_get_sta_len_bytes()` | A's state = `SS_LEN` (stores `K_A`) |
| `kex_get_stb_len_bytes()` | Returns 0 (B has no state) |
| `kex_get_total_msg_len_bytes()` | `U_BYTES + HINT_BYTES` (= `\|m1\|`) |
| `kex_init_a` | A is anonymous: sets all lengths to 0 |
| `kex_init_b` | B calls `KeyGen()` to produce `(pk_B, sk_B)` |
| `kex_generate_pass1_msg_a` | A: expand coins → Ū_A, PExt → H_A, KDF → K_A; m1 = (Ū_A, H_A); **protocol done** |
| `kex_generate_pass2_msg_b` | No-op stub |
| `kex_generate_pass3_msg_a` | No-op stub |
| `kex_derive_ss_a` | A copies K_A from `sta` |
| `kex_derive_ss_b` | B: decompress U'_A, PRec(U'_A·ρ(s_B), H_A) → k_B, KDF → K_B |

## NTT

Polynomial products use the same portable 16-bit Montgomery negacyclic NTT as
the KEM (`ntt_inline.h`, C99; `ntt_avx2.h` for AVX2) — numerically identical to
schoolbook multiplication.

## Security

NAIBI-KEX (NI-DH-ES) security reduces to sRLWEAα / MLWE (one-sample for the
ephemeral DH product, multi-sample for the long-term DH product). B is implicitly
authenticated through the hardness of recovering `s_B` from the long-term DH
product. The corrected hint direction (ephemeral party emits) eliminates
key-mismatch attacks on `s_B`; see the supporting documentation, Algorithm 4 and
Theorem ES-DH.
