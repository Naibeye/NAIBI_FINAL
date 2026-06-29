# NAIBI

**NAIBI** is a post-quantum cryptographic scheme providing both a **binding IND-CCA2 Key Encapsulation Mechanism (KEM)** and an **unauthenticated ephemeral Key Exchange (KEX)**, built on the Module-LWE (MLWE) / sRLWEAα hard lattice problem.

The scheme comes in two structural variants — *Full* (k×k matrix) and *Compact* (one-row) — each submitted as a KEM and as a KEM-derived KEX, yielding four submission suites across three NGCC security levels.

## Submission suites

| Suite | Primitive | Variant | Description |
|---|---|---|---|
| [NAIBI_KEM_FULL](NAIBI_KEM_FULL/README.md) | KEM | Full (k×k) | Widest security margin; full matrix pk and ct |
| [NAIBI_KEM_COMPACT](NAIBI_KEM_COMPACT/README.md) | KEM | Compact (row-0) | ~50% smaller pk and ct at equal security |
| [NAIBI_KEX_FULL](NAIBI_KEX_FULL/README.md) | KEX | Full (k×k) | NI-DH-ES (one-pass, ephemeral-static) built on the full KEM |
| [NAIBI_KEX_COMPACT](NAIBI_KEX_COMPACT/README.md) | KEX | Compact (row-0) | NI-DH-ES (one-pass, ephemeral-static) built on the compact KEM |

## Parameter sets

### KEM — Full variant

| Instance | k | n | q | \|pk\| (B) | \|sk\| (B) | \|ct\| (B) | Security |
|---|---|---|---|---|---|---|---|
| NAIBI-I   | 2 | 512  | 19457 |  2848 |  3168 |  3104 | NGCC-128 |
| NAIBI-V   | 2 | 1024 | 40961 |  6176 |  6752 |  6688 | NGCC-256 |
| NAIBI-VII | 2 | 2048 | 40961 | 13344 | 14464 | 14400 | NGCC-512 |

### KEM — Compact variant

| Instance | k | n | q | \|pk\| (B) | \|sk\| (B) | \|ct\| (B) | Security |
|---|---|---|---|---|---|---|---|
| NAIBI-compact-I   | 2 | 512  | 19457 | 1440 | 1760 | 1472 | NGCC-128 |
| NAIBI-compact-V   | 2 | 1024 | 40961 | 3104 | 3680 | 3136 | NGCC-256 |
| NAIBI-compact-512 | 2 | 2048 | 40961 | 6688 | 7808 | 6752 | NGCC-512 |

All instances share: α=3, η=1. Shared secret: 32 bytes (NGCC-128/256), 64 bytes (NGCC-512).

### KEX sizes (NI-DH-ES, one-pass)

`pk_B` / `sk_B` = B's static long-term key pair (distributed via PKI, one-time).  
`m1` = A's sole message = KEM ciphertext. `sta` = shared secret stored by A (= `|ss|`).

| Instance | \|pk_B\| (B) | \|sk_B\| (B) | \|m1\|=\|ct\| (B) | \|ss\| (B) | Security |
|---|---|---|---|---|---|
| NAIBI-KEX-I            |  2848 |  3168 |  3104 | 32 | NGCC-128 |
| NAIBI-KEX-V            |  6176 |  6752 |  6688 | 32 | NGCC-256 |
| NAIBI-KEX-VII          | 13344 | 14464 | 14400 | 64 | NGCC-512 |
| NAIBI-KEX-compact-I    |  1440 |  1760 |  1472 | 32 | NGCC-128 |
| NAIBI-KEX-compact-V    |  3104 |  3680 |  3136 | 32 | NGCC-256 |
| NAIBI-KEX-compact-512  |  6688 |  7808 |  6752 | 64 | NGCC-512 |

## Repository layout

```
NAIBI_FINAL/
├── Makefile                  ← top-level build driver (24 directories)
├── NAIBI_KEM_FULL/           ← Full-variant IND-CCA2 KEM
│   ├── Implementations/
│   │   ├── Reference_Implementation/   NAIBI_FULL_{128,256,512}/
│   │   └── Optimized_Implementation/   NAIBI_FULL_{128,256,512}/  (AVX2)
│   ├── Test_Vectors/
│   └── Self_Assessment/
├── NAIBI_KEM_COMPACT/        ← Compact-variant IND-CCA2 KEM
│   └── Implementations/
│       ├── Reference_Implementation/   NAIBI_COMPACT_{128,256,512}/
│       └── Optimized_Implementation/   NAIBI_COMPACT_{128,256,512}/
├── NAIBI_KEX_FULL/           ← Full-variant ephemeral KEX
├── NAIBI_KEX_COMPACT/        ← Compact-variant ephemeral KEX
├── NAIBI_PYTHON/             ← Python reference implementations
│   ├── naibi_full.py
│   ├── naibi_compact.py
│   ├── auxfunc.py
│   ├── drng.py
│   ├── sm3.py
│   └── validate_kat.py
└── bench/                    ← standalone benchmarks and cycle-count results
    ├── RESULTS.md
    ├── RESULTS_MONT.md
    └── RESULTS_AVX2.md
```

## Build

The top-level [Makefile](Makefile) recurses into all 24 build directories (4 suites × 3 levels × 2 variants).

```sh
make            # build all 24 directories
make test       # build + run every self-test
make kat        # (re)generate all KAT test-vector files
make bench      # build + run all Self-Assessment benchmarks
make clean      # clean all directories
make list       # print the 24 build directories
make help       # show all targets
```

**Scope selectors** (compose freely):

```sh
make kem | kex                  # only KEM or KEX suites
make kem-full | kem-compact     # one KEM suite
make kex-full | kex-compact     # one KEX suite
make ref | opt                  # only reference or only AVX2 variants
make test-kem | test-kex
make test-ref | test-opt
```

Parallel builds are supported: `make -j8 all`.

> The optimized variants require an AVX2-capable x86 toolchain. Use `make ref` on other platforms.

### Building a single instance

```sh
cd NAIBI_KEM_FULL/Implementations/Reference_Implementation/NAIBI_FULL_128
make            # builds naibikem_test and kat_kem
make test       # 50 round-trip trials
make kat        # generates Test_Vectors/KAT_KEM_NAIBI_FULL_128.txt
```

Replace `NAIBI_FULL_128` with `NAIBI_FULL_256`, `NAIBI_FULL_512`,
`NAIBI_COMPACT_128`, etc. as needed.

## Algorithm

NAIBI-PKE-OTP is a hashed-ElGamal OTP with Peikert randomized doubling /
reconciliation, lifted into an IND-CCA2 KEM via the Fujisaki–Okamoto transform
with implicit rejection (FO⊥).

**Key structure (full variant):**

```
pk = seed_A  ||  Compress(A·ρ(s) + ρ(e), d_t)   (k² polys)
sk = pack(s) ||  pk  ||  H(pk)  ||  z            (z: implicit-rejection nonce)
ct = Compress(u, d_u)  ||  c(32 B)  ||  pack(h)  (k² polys + k²n hint bits)
ss = KDF(K̄ || H(ct)),   (K̄, r) = G(m || H(pk)), re-enc check
```

**KEX protocol (NI-DH-ES, one-pass, ephemeral-static, direct Peikert reconciliation):**

```
Initiator A (ephemeral)                       Responder B (static long-term)
-----------------------                       ------------------------------
                                              (pk_B, sk_B) = KeyGen()   [once]
(s', e', e'', ebar) ← expand_coins(random)
ū_A = Compress(a^T[0]·ρ(s') + e', d_u)
r_A = τ'_B·ρ(s') + e''
(h_A, k_A) = PExt(r_A; ebar)                 [A emits the hint]
K_A = XOF("NAIBI-KDF" || k_A || ū_A || pk_B)
m1 = (ū_A, h_A)  ─── m1 ──►
                                              u'_A = Decompress(ū_A, d_u)
                                              k_B  = PRec(u'_A·ρ(s_B), h_A)
                                              K_B  = XOF("NAIBI-KDF" || k_B || ū_A || pk_B)
```

A is anonymous (no long-term key). B is implicitly authenticated via sRLWEAα hardness.
The ephemeral party A emits the hint to prevent key-mismatch attacks on B's static `s_B`.

Hash suite: SHA3-256 (`H`), SHA3-512 (`G`), SHAKE-256 (`KDF`), SHAKE-128 (`XOF`).

Polynomial arithmetic uses a portable 16-bit Montgomery negacyclic NTT (`ntt_inline.h`, C99), numerically identical to schoolbook multiplication. NTT constants:

| Level | n | q | ψ |
|---|---|---|---|
| NGCC-128 | 512  | 19457 | 5  |
| NGCC-256 | 1024 | 40961 | 32 |
| NGCC-512 | 2048 | 40961 | 28 |

## Python reference

Pure-Python implementations in [NAIBI_PYTHON/](NAIBI_PYTHON/) are provided for
readability and cross-checking:

```sh
python3 NAIBI_PYTHON/naibi_full.py
python3 NAIBI_PYTHON/naibi_compact.py
python3 NAIBI_PYTHON/validate_kat.py   # check Python output against C KAT vectors
```

## Benchmarks

CPU: Intel Core i7-1265U · 100 iterations, 10 warmup · cycles via `rdtsc/rdtscp` (CPUID-serialised).  
ref build: `-std=c99 -O2 -Wpedantic` · AVX2 build: `-O3 -march=x86-64 -mavx2 -mtune=native -flto`.  
Full results and comparison scripts are in [bench/](bench/).

### Full KEM (k×k matrix) — ref vs AVX2 cycle counts

| Instance | KeyGen ref | KeyGen AVX2 | ×speedup | Encaps ref | Encaps AVX2 | ×speedup | Decaps ref | Decaps AVX2 | ×speedup |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| NAIBI-I (NGCC-128)   | 1,221,206 | 1,141,369 | 1.07× | 2,115,101 | 1,763,166 | 1.20× |  2,845,624 |  2,041,523 | 1.39× |
| NAIBI-V (NGCC-256)   | 3,268,281 | 3,855,819 | 0.85× | 5,096,249 | 4,263,758 | 1.20× |  6,531,738 |  4,780,923 | 1.37× |
| NAIBI-VII (NGCC-512) | 5,807,198 | 4,941,534 | 1.18× | 10,270,089 | 7,923,771 | 1.30× | 14,453,048 |  9,446,740 | 1.53× |

### Compact KEM (one-row) — ref vs AVX2 cycle counts

| Instance | KeyGen ref | KeyGen AVX2 | ×speedup | Encaps ref | Encaps AVX2 | ×speedup | Decaps ref | Decaps AVX2 | ×speedup |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| NAIBI-compact-I (NGCC-128)   |   963,170 |   462,029 | 2.08× | 1,492,911 |   575,225 | 2.60× |  1,918,548 |    760,932 | 2.52× |
| NAIBI-compact-V (NGCC-256)   | 3,631,042 |   937,609 | 3.87× | 3,536,975 | 1,239,655 | 2.85× |  4,557,849 |  1,611,558 | 2.83× |
| NAIBI-compact-512 (NGCC-512) | 4,999,477 | 1,876,026 | 2.66× | 6,960,615 | 2,547,242 | 2.73× | 12,706,621 |  3,338,694 | 3.81× |

### AVX2 vs liboqs peers — NGCC-128

| Variant | Peer | NAIBI KeyGen | Peer KeyGen | ratio | NAIBI Encaps | Peer Encaps | ratio | NAIBI Decaps | Peer Decaps | ratio |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Full (NAIBI-I)           | BIKE-L1    | 1,141,369 |    488,031 |  2.34× | 1,763,166 |    114,781 | 15.36× | 2,041,523 |  1,764,309 |  1.16× |
| Full (NAIBI-I)           | HQC-128    | 1,141,369 |  4,006,874 | 0.28× ✓ | 1,763,166 |  8,022,274 | 0.22× ✓ | 2,041,523 | 12,212,770 | 0.17× ✓ |
| Full (NAIBI-I)           | ML-KEM-512 | 1,141,369 |     25,015 | 45.63× | 1,763,166 |     27,681 | 63.70× | 2,041,523 |     32,918 | 62.02× |
| Compact (NAIBI-compact-I) | BIKE-L1    |   462,029 |    488,031 |  0.95× ✓ |   575,225 |    114,781 |  5.01× |   760,932 |  1,764,309 |  0.43× ✓ |
| Compact (NAIBI-compact-I) | HQC-128    |   462,029 |  4,006,874 | 0.12× ✓ |   575,225 |  8,022,274 | 0.07× ✓ |   760,932 | 12,212,770 |  0.06× ✓ |
| Compact (NAIBI-compact-I) | ML-KEM-512 |   462,029 |     25,015 | 18.47× |   575,225 |     27,681 | 20.78× |   760,932 |     32,918 |  23.12× |

### AVX2 vs liboqs peers — NGCC-256

| Variant | Peer | NAIBI KeyGen | Peer KeyGen | ratio | NAIBI Encaps | Peer Encaps | ratio | NAIBI Decaps | Peer Decaps | ratio |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Full (NAIBI-V)           | BIKE-L3    | 3,855,819 |  1,404,939 |  2.74× | 4,263,758 |    261,627 | 16.30× | 4,780,923 |  5,555,566 | 0.86× ✓ |
| Full (NAIBI-V)           | HQC-192    | 3,855,819 | 11,604,964 | 0.33× ✓ | 4,263,758 | 23,162,790 | 0.18× ✓ | 4,780,923 | 35,036,211 | 0.14× ✓ |
| Full (NAIBI-V)           | ML-KEM-768 | 3,855,819 |     40,477 | 95.26× | 4,263,758 |     42,665 | 99.94× | 4,780,923 |     51,441 | 92.94× |
| Compact (NAIBI-compact-V) | BIKE-L3    |   937,609 |  1,404,939 |  0.67× ✓ | 1,239,655 |    261,627 |  4.74× | 1,611,558 |  5,555,566 |  0.29× ✓ |
| Compact (NAIBI-compact-V) | HQC-192    |   937,609 | 11,604,964 | 0.08× ✓ | 1,239,655 | 23,162,790 | 0.05× ✓ | 1,611,558 | 35,036,211 |  0.05× ✓ |
| Compact (NAIBI-compact-V) | ML-KEM-768 |   937,609 |     40,477 | 23.16× | 1,239,655 |     42,665 | 29.06× | 1,611,558 |     51,441 |  31.33× |

### AVX2 vs liboqs peers — NGCC-512

| Variant | Peer | NAIBI KeyGen | Peer KeyGen | ratio | NAIBI Encaps | Peer Encaps | ratio | NAIBI Decaps | Peer Decaps | ratio |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Full (NAIBI-VII)             | BIKE-L5     | 4,941,534 |  3,387,735 |  1.46× |  7,923,771 |    541,869 | 14.62× |  9,446,740 | 14,496,986 |  0.65× ✓ |
| Full (NAIBI-VII)             | HQC-256     | 4,941,534 | 28,735,345 | 0.17× ✓ |  7,923,771 | 57,156,023 | 0.14× ✓ |  9,446,740 | 86,767,363 |  0.11× ✓ |
| Full (NAIBI-VII)             | ML-KEM-1024 | 4,941,534 |     74,486 | 66.34× |  7,923,771 |     81,713 | 96.97× |  9,446,740 |     92,412 | 102.22× |
| Compact (NAIBI-compact-512)  | BIKE-L5     | 1,876,026 |  3,387,735 | 0.55× ✓ |  2,547,242 |    541,869 |  4.70× |  3,338,694 | 14,496,986 |  0.23× ✓ |
| Compact (NAIBI-compact-512)  | HQC-256     | 1,876,026 | 28,735,345 | 0.07× ✓ |  2,547,242 | 57,156,023 | 0.04× ✓ |  3,338,694 | 86,767,363 |  0.04× ✓ |
| Compact (NAIBI-compact-512)  | ML-KEM-1024 | 1,876,026 |     74,486 | 25.18× |  2,547,242 |     81,713 | 31.17× |  3,338,694 |     92,412 |  36.13× |

> Ratio < 1 (✓) means NAIBI is faster. Peer cycles: liboqs Release build, same TSC harness.  
> ML-KEM uses liboqs' AVX2-native NTT; HQC/BIKE use liboqs' C reference paths.

## Authors

| # | Name | Affiliation |
|---|---|---|
| 1 | Sidoine Djimnaibeye | CHADUP, Dakar, Senegal |
| 2 | Djiby Sow | Dept. of Mathematics and Computer Science, Université Cheikh Anta Diop (UCAD), Dakar, Senegal |
| 3 | Daniel Tieudjo | Dept. of Mathematics and Computer Science, University of Ngaoundéré, Cameroon |
| 4 | Mahamat Borgou Hassan | Dept. of Mathematics and Computer Science, ENASTIC, N'Djamena, Chad |
| 5 | Ganga Tchawa | National Agency for Secure Documents (ANATS), N'Djamena, Chad |

## Papers

- [NAIBI: A Binding KEM and Ephemeral Key Agreement](NAIBI:%20A%20Binding%20KEM%20and%20Ephemeral%20Key%20Agreement.pdf)
- [NAIBI-Full: A Binding Module-LWE KEM and Ephemeral Key Agreement from Non-Split Commutative Algebras](NAIBI_KEM_FULL/NAIBI-Full:%20A%20Binding%20Module-LWE%20KEM%20and%20Ephemeral%20Key%20Agreement%20from%20Non-Split%20Commutative%20Algebras.pdf)
- [NAIBI-Compact: A Bandwidth-Optimised Binding sRLWEAα KEM from Non-Split Commutative Algebras](NAIBI_KEM_COMPACT/NAIBI-Compact:%20A%20Bandwidth-Optimised%20Binding%20sRLWEAα%20KEM%20from%20Non-Split%20Commutative%20Algebras.pdf)
