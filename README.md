# NAIBI

**NAIBI** is a post-quantum cryptographic scheme providing both a **binding IND-CCA2 Key Encapsulation Mechanism (KEM)** and an **unauthenticated ephemeral Key Exchange (KEX)**, built on the Module-LWE (MLWE) / sRLWEAα hard lattice problem.

The scheme comes in two structural variants — *Full* (k×k matrix) and *Compact* (one-row) — each submitted as a KEM and as a KEM-derived KEX, yielding four submission suites across three NGCC security levels.

## Submission suites

| Suite | Primitive | Variant | Description |
|---|---|---|---|
| [NAIBI_KEM_FULL](NAIBI_KEM_FULL/README.md) | KEM | Full (k×k) | Widest security margin; full matrix pk and ct |
| [NAIBI_KEM_COMPACT](NAIBI_KEM_COMPACT/README.md) | KEM | Compact (row-0) | ~50% smaller pk and ct at equal security |
| [NAIBI_KEX_FULL](NAIBI_KEX_FULL/README.md) | KEX | Full (k×k) | Ephemeral 2-pass key exchange from the full KEM |
| [NAIBI_KEX_COMPACT](NAIBI_KEX_COMPACT/README.md) | KEX | Compact (row-0) | Ephemeral 2-pass key exchange from the compact KEM |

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

### KEX message sizes

| Instance | \|m1\| (B) | \|m2\| (B) | \|sta\| (B) | \|ss\| (B) | Security |
|---|---|---|---|---|---|
| NAIBI-KEX-I            | 2848  | 3104  | 3168  | 32 | NGCC-128 |
| NAIBI-KEX-V            | 6176  | 6688  | 6752  | 32 | NGCC-256 |
| NAIBI-KEX-VII          | 13344 | 14400 | 14464 | 64 | NGCC-512 |
| NAIBI-KEX-compact-I    | 1440  | 1472  | 1760  | 32 | NGCC-128 |
| NAIBI-KEX-compact-V    | 3104  | 3136  | 3680  | 32 | NGCC-256 |
| NAIBI-KEX-compact-512  | 6688  | 6752  | 7808  | 64 | NGCC-512 |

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

**KEX protocol (2-pass, KEM-to-KEX):**

```
Initiator A                              Responder B
-----------                              -----------
(epk, esk) = KEM.KeyGen()
m1 = epk          ─── m1 (epk) ──►
                                         (ct, ss) = KEM.Encaps(epk)
                  ◄── m2 (ct)  ───       m2 = ct
ss_A = KEM.Decaps(esk, ct)               ss_B = ss
```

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
| NAIBI-compact-I (NGCC-128)   |   963,170 |   671,134 | 1.44× | 1,492,911 |   876,502 | 1.70× |  1,918,548 |  1,126,884 | 1.70× |
| NAIBI-compact-V (NGCC-256)   | 3,631,042 | 1,651,326 | 2.20× | 3,536,975 | 1,916,279 | 1.85× |  4,557,849 |  2,488,470 | 1.83× |
| NAIBI-compact-512 (NGCC-512) | 4,999,477 | 2,991,298 | 1.67× | 6,960,615 | 3,810,933 | 1.83× | 12,706,621 |  4,963,382 | 2.56× |

### AVX2 vs liboqs peers — NGCC-128

| Variant | Peer | NAIBI KeyGen | Peer KeyGen | ratio | NAIBI Encaps | Peer Encaps | ratio | NAIBI Decaps | Peer Decaps | ratio |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Full (NAIBI-I)           | BIKE-L1    | 1,141,369 |    488,031 |  2.34× | 1,763,166 |    114,781 | 15.36× | 2,041,523 |  1,764,309 |  1.16× |
| Full (NAIBI-I)           | HQC-128    | 1,141,369 |  4,006,874 | 0.28× ✓ | 1,763,166 |  8,022,274 | 0.22× ✓ | 2,041,523 | 12,212,770 | 0.17× ✓ |
| Full (NAIBI-I)           | ML-KEM-512 | 1,141,369 |     25,015 | 45.63× | 1,763,166 |     27,681 | 63.70× | 2,041,523 |     32,918 | 62.02× |
| Compact (NAIBI-compact-I) | BIKE-L1    |   671,134 |    488,031 |  1.37× |   876,502 |    114,781 |  7.64× | 1,126,884 |  1,764,309 |  0.64× ✓ |
| Compact (NAIBI-compact-I) | HQC-128    |   671,134 |  4,006,874 | 0.17× ✓ |   876,502 |  8,022,274 | 0.11× ✓ | 1,126,884 | 12,212,770 |  0.09× ✓ |
| Compact (NAIBI-compact-I) | ML-KEM-512 |   671,134 |     25,015 | 26.83× |   876,502 |     27,681 | 31.66× | 1,126,884 |     32,918 |  34.23× |

### AVX2 vs liboqs peers — NGCC-256

| Variant | Peer | NAIBI KeyGen | Peer KeyGen | ratio | NAIBI Encaps | Peer Encaps | ratio | NAIBI Decaps | Peer Decaps | ratio |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Full (NAIBI-V)           | BIKE-L3    | 3,855,819 |  1,404,939 |  2.74× | 4,263,758 |    261,627 | 16.30× | 4,780,923 |  5,555,566 | 0.86× ✓ |
| Full (NAIBI-V)           | HQC-192    | 3,855,819 | 11,604,964 | 0.33× ✓ | 4,263,758 | 23,162,790 | 0.18× ✓ | 4,780,923 | 35,036,211 | 0.14× ✓ |
| Full (NAIBI-V)           | ML-KEM-768 | 3,855,819 |     40,477 | 95.26× | 4,263,758 |     42,665 | 99.94× | 4,780,923 |     51,441 | 92.94× |
| Compact (NAIBI-compact-V) | BIKE-L3    | 1,651,326 |  1,404,939 |  1.18× | 1,916,279 |    261,627 |  7.33× | 2,488,470 |  5,555,566 |  0.45× ✓ |
| Compact (NAIBI-compact-V) | HQC-192    | 1,651,326 | 11,604,964 | 0.14× ✓ | 1,916,279 | 23,162,790 | 0.08× ✓ | 2,488,470 | 35,036,211 |  0.07× ✓ |
| Compact (NAIBI-compact-V) | ML-KEM-768 | 1,651,326 |     40,477 | 40.80× | 1,916,279 |     42,665 | 44.91× | 2,488,470 |     51,441 |  48.38× |

### AVX2 vs liboqs peers — NGCC-512

| Variant | Peer | NAIBI KeyGen | Peer KeyGen | ratio | NAIBI Encaps | Peer Encaps | ratio | NAIBI Decaps | Peer Decaps | ratio |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Full (NAIBI-VII)             | BIKE-L5     | 4,941,534 |  3,387,735 |  1.46× |  7,923,771 |    541,869 | 14.62× |  9,446,740 | 14,496,986 |  0.65× ✓ |
| Full (NAIBI-VII)             | HQC-256     | 4,941,534 | 28,735,345 | 0.17× ✓ |  7,923,771 | 57,156,023 | 0.14× ✓ |  9,446,740 | 86,767,363 |  0.11× ✓ |
| Full (NAIBI-VII)             | ML-KEM-1024 | 4,941,534 |     74,486 | 66.34× |  7,923,771 |     81,713 | 96.97× |  9,446,740 |     92,412 | 102.22× |
| Compact (NAIBI-compact-512)  | BIKE-L5     | 2,991,298 |  3,387,735 | 0.88× ✓ |  3,810,933 |    541,869 |  7.03× |  4,963,382 | 14,496,986 |  0.34× ✓ |
| Compact (NAIBI-compact-512)  | HQC-256     | 2,991,298 | 28,735,345 | 0.10× ✓ |  3,810,933 | 57,156,023 | 0.07× ✓ |  4,963,382 | 86,767,363 |  0.06× ✓ |
| Compact (NAIBI-compact-512)  | ML-KEM-1024 | 2,991,298 |     74,486 | 40.16× |  3,810,933 |     81,713 | 46.64× |  4,963,382 |     92,412 |  53.72× |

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
