/*
NAIBI-compact-KEX Optimized Implementation (AVX2).

NAIBI-compact-KEX-ES (NI-DH-ES) is a non-interactive ephemeral-static key
exchange built directly on the reconciliation layer of NAIBI-compact (the
one-row compact variant), implementing Algorithm 4 of the specification.
No FO transform, no XOR mask, no MAC confirmation pass.

      Initiator A (ephemeral)              Responder B (static long-term)
      -----------------------              ------------------------------
                                    (pkB, skB) <- KeyGen()
      coins <- random(32)
      (s',e',e'',ebar) <- expand_coins_row(coins)
      ū_A = Compress(A[0]*ρ(s')+e', d_u)
      h_A, k_A = PExt(τ'_B*ρ(s')+e''; ebar)
      K_A = KDF(k_A || ū_A || pkB)
      m1 = (ū_A, h_A)  ------- m1 ------->
                                    u'_A = Decompress(ū_A, d_u)
                                    k_B  = PRec(u'_A*ρ(s_B), h_A)
                                    K_B  = KDF(k_B || ū_A || pkB)

Both parties hold the same SS_LEN-byte shared secret K_A == K_B.
B is implicitly authenticated; A is anonymous.
Inner multiplications use the AVX2-accelerated negacyclic NTT (ntt_avx2.h).

Parameter sets (selected by NAIBI_LEVEL in KEX_AlgorithmInstance.h):
    NAIBI_LEVEL == 1 -> NAIBI-KEX-compact-ES-I    k=2, n=512,  q=19457  (NGCC-128)
    NAIBI_LEVEL == 5 -> NAIBI-KEX-compact-ES-V    k=2, n=1024, q=40961  (NGCC-256)
    NAIBI_LEVEL == 7 -> NAIBI-KEX-compact-ES-512  k=2, n=2048, q=40961  (NGCC-512)

All hashing/XOF goes through sm3hash / pseudoXOF (auxfunc) and all randomness
through drng_algorithm, exactly as in the compact KEM reference.
*/

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "KEX_AlgorithmInstance.h"
#include "drng.h"
#include "auxfunc.h"
#include "ntt_avx2.h"   /* negacyclic 16-bit Montgomery NTT */

extern DRNG_ctx drng_algorithm;

#ifndef NAIBI_LEVEL
#define NAIBI_LEVEL 3
#endif

#if NAIBI_LEVEL == 1
#  define N      512
#  define Q      19457
#  define K      2
#  define D_T    11
#  define D_U    11
#elif NAIBI_LEVEL == 5
#  define N      1024
#  define Q      40961
#  define K      2
#  define D_T    12
#  define D_U    12
#elif NAIBI_LEVEL == 7
#  define N      2048
#  define Q      40961
#  define K      2
#  define D_T    13
#  define D_U    13
#else
#  error "NAIBI_LEVEL must be 1, 5, or 7"
#endif

#define ALPHA     3
#define ETA       1            /* ternary secret/error: chi_1, coeffs in {-1,0,1} */
#define SS_LEN    64
#define SEED_LEN  32
#define COINS_LEN 32
#define Z_LEN     64            /* NGCC-512: 512-bit reject secret */

/* Compact reconciliation: always N_KEY = 256 key/hint bits (all levels). */
#define N_KEY      256

/* Public key: seed_A(32) || tau_hat (row 0 of bar_t, k polys at d_t bits/coef). */
#define T_ROW_BYTES      (K * N * D_T / 8)
#define PK_BYTES         (SEED_LEN + T_ROW_BYTES)

/* Ciphertext u part: bar_u row 0 = Compress(u[0,:], d_u), k polys at d_u bits. */
#define U_ROW_BYTES      (K * N * D_U / 8)

/* Compact hint / raw-key bit string: N_KEY bits = 32 bytes. */
#define HINT_BYTES       (N_KEY / 8)

/* Total ciphertext: Compress(u[0,:],d_u) || c(32) || pack(h). */

/* Secret-key payload (FO!perp): pack(s) || pk || H(pk) || z. */
#define S_BYTES_PER_POLY (N * 2 / 8)
#define S_BYTES          (K * S_BYTES_PER_POLY)
#define SK_BYTES         (S_BYTES + PK_BYTES + 32 + Z_LEN)

typedef struct { int32_t c[N]; } poly_t;

/* ---- Modular and polynomial arithmetic --------------------------------- */
#define BARRETT_M ((uint64_t)((((__uint128_t)1) << 64) / (uint64_t)(Q)))

/* Reduce a signed 64-bit value into the canonical range [0, Q). */
static int32_t mod_q(int64_t x)
{
	int neg = (x < 0);
	uint64_t a = neg ? (uint64_t)(-x) : (uint64_t)x;
	uint64_t q_est = (uint64_t)(((__uint128_t)a * BARRETT_M) >> 64);
	uint64_t r = a - q_est * (uint64_t)Q;
	if (r >= (uint64_t)Q) r -= (uint64_t)Q;
	int32_t out = (int32_t)r;
	if (neg && out) out = (int32_t)Q - out;
	return out;
}

static void poly_add(poly_t *r, const poly_t *a, const poly_t *b)
{
	for (int i = 0; i < N; i++)
		r->c[i] = mod_q((int64_t)a->c[i] + b->c[i]);
}

static void poly_scalar(poly_t *r, const poly_t *a, int32_t s)
{
	for (int i = 0; i < N; i++)
		r->c[i] = mod_q((int64_t)a->c[i] * s);
}

/* ---- M_k(R_q) and A_alpha helpers -------------------------------------- */
typedef struct { poly_t e[K][K]; } mat_t;
typedef struct { poly_t u[K];   } algebra_t;

/* rho(u)_{r,c} = u_{r-c}            if r >= c
 *              = alpha * u_{k+r-c}  if r <  c.                       (eq:rho) */
static void rho_to_mat(mat_t *M, const algebra_t *u)
{
	for (int r = 0; r < K; r++)
		for (int c = 0; c < K; c++) {
			if (r >= c)
				M->e[r][c] = u->u[r - c];
			else
				poly_scalar(&M->e[r][c], &u->u[K + r - c], ALPHA);
		}
}


/* ---- Hash / XOF (Section "Symmetric primitives") ----------------------- */
/* Hash = SHA3-256 (ICCS placeholder: sm3hash-256). */
static void H32(const unsigned char *in, unsigned long long n,
                unsigned char out[32])
{
	sm3hash(256, in, n * 8ULL, out);
}

/* Generic XOF = SHAKE-128 (ICCS placeholder: pseudoXOF). */
static void XOF(const unsigned char *in, unsigned long long n,
                unsigned char *out, unsigned long long out_n)
{
	pseudoXOF(out_n * 8ULL, in, n * 8ULL, out);
}

/* ---- Bit-stream pack/unpack helpers ------------------------------------ */
/* d-bit little-endian-within-coefficient packing (matches pack_dbits in the
 * Python reference): bit b of coefficient i is stored at absolute bit i*d+b,
 * and absolute bit p lives in out[p>>3] at position (p&7) (LSB first). */
static void dbits_write(unsigned char *out, size_t coef_index, uint32_t v, int d)
{
	size_t base = coef_index * (size_t)d;
	for (int b = 0; b < d; b++) {
		size_t p = base + (size_t)b;
		out[p >> 3] |= (unsigned char)(((v >> b) & 1u) << (p & 7));
	}
}

static uint32_t dbits_read(const unsigned char *in, size_t coef_index, int d)
{
	size_t base = coef_index * (size_t)d;
	uint32_t v = 0;
	for (int b = 0; b < d; b++) {
		size_t p = base + (size_t)b;
		v |= (uint32_t)((in[p >> 3] >> (p & 7)) & 1u) << b;
	}
	return v;
}

/* Single-bit (LSB-first) string pack/unpack for the N_KEY hint and key bits. */
static void bit_set(unsigned char *out, size_t i, int bit)
{
	if (bit) out[i >> 3] |= (unsigned char)(1u << (i & 7));
}

static int bit_get(const unsigned char *in, size_t i)
{
	return (in[i >> 3] >> (i & 7)) & 1;
}

/* ---- Sampling ---------------------------------------------------------- */

/* Uniform R_q polynomial by rejection (matches _sample_uniform_poly): the XOF
 * input is seed(32) || domsep(2) || counter(2, little-endian); candidates are
 * 2-byte little-endian values (q < 2^16), accepted when < q. */
static void sample_uniform_poly(poly_t *p, const unsigned char seed[SEED_LEN],
                                unsigned char dom_i, unsigned char dom_j)
{
	const size_t bpc = 2;
	size_t block     = (size_t)N * bpc * 4;
	if (block < 2048) block = 2048;

	unsigned char in[SEED_LEN + 4];
	unsigned char *buf = (unsigned char *)malloc(block);
	int count = 0;
	uint16_t counter = 0;

	memcpy(in, seed, SEED_LEN);
	in[SEED_LEN + 0] = dom_i;
	in[SEED_LEN + 1] = dom_j;

	while (count < N) {
		in[SEED_LEN + 2] = (unsigned char)(counter & 0xff);
		in[SEED_LEN + 3] = (unsigned char)((counter >> 8) & 0xff);
		XOF(in, SEED_LEN + 4, buf, block);
		for (size_t i = 0; i + bpc <= block && count < N; i += bpc) {
			uint32_t v = (uint32_t)buf[i] | ((uint32_t)buf[i + 1] << 8);
			if (v < (uint32_t)Q)
				p->c[count++] = (int32_t)v;
		}
		counter++;
	}
	free(buf);
}

/* Centred binomial chi_eta from a byte buffer (matches _cbd_from_bytes):
 * coefficient i reads 2*eta consecutive bits (LSB-first), first eta for a,
 * next eta for b, and sets coef = (a - b) mod q.  For eta=1 this is ternary. */
static void cbd_from_bytes(poly_t *p, const unsigned char *buf)
{
	const int bits_per = 2 * ETA;
	for (int i = 0; i < N; i++) {
		int base = i * bits_per;
		int a = 0, b = 0;
		for (int t = 0; t < ETA; t++) {
			int idx = base + t;
			a += (buf[idx >> 3] >> (idx & 7)) & 1;
		}
		for (int t = 0; t < ETA; t++) {
			int idx = base + ETA + t;
			b += (buf[idx >> 3] >> (idx & 7)) & 1;
		}
		int v = a - b;
		p->c[i] = (int32_t)((v < 0) ? v + Q : v);
	}
}

#define CBD_BYTES_PER_POLY (((2 * ETA * N) + 7) / 8)

/* Deterministic CBD sample of one R_q polynomial from seed||nonce (1 byte). */
static void sample_cbd_poly(poly_t *p, const unsigned char seed[32],
                            unsigned char nonce)
{
	unsigned char in[33];
	unsigned char buf[CBD_BYTES_PER_POLY];
	memcpy(in, seed, 32);
	in[32] = nonce;
	XOF(in, 33, buf, CBD_BYTES_PER_POLY);
	cbd_from_bytes(p, buf);
}

/* Sample the structured secret s = (s_0,...,s_{k-1}) in A_alpha from CBD,
 * using k consecutive nonces starting at nonce0. */
static void sample_secret(algebra_t *s, const unsigned char seed[32],
                          unsigned char nonce0)
{
	for (int i = 0; i < K; i++)
		sample_cbd_poly(&s->u[i], seed, (unsigned char)(nonce0 + i));
}

/* Sample the N_KEY compact doubling bits ebar in {-1,0,1} (Definition 4):
 * 2 bits per coefficient (LSB-first), ebar = b1 - b0 in {-1,0,1}, drawn from
 * XOF(seed||nonce).  (b0,b1): (0,0)->0,(0,1)->1,(1,0)->-1,(1,1)->0 (Pr[0]=1/2). */
#define EBAR_FLAT_BYTES (((2 * N_KEY) + 7) / 8)

static void sample_ebar_flat(int8_t ebar[N_KEY], const unsigned char seed[32],
                             unsigned char nonce)
{
	unsigned char in[33];
	unsigned char buf[EBAR_FLAT_BYTES];
	memcpy(in, seed, 32);
	in[32] = nonce;
	XOF(in, 33, buf, EBAR_FLAT_BYTES);

	for (int idx = 0; idx < N_KEY; idx++) {
		size_t p0 = 2 * (size_t)idx, p1 = 2 * (size_t)idx + 1;
		int b0 = (buf[p0 >> 3] >> (p0 & 7)) & 1;
		int b1 = (buf[p1 >> 3] >> (p1 & 7)) & 1;
		ebar[idx] = (int8_t)(b1 - b0);
	}
}

/* ── Piste 3: expand only row 0 of A, pre-NTT (avoids K² uniform samples
 * and K forward NTTs that were recomputed on every keygen/enc call). */
static void expand_a_row0_ntt(int32_t A0_ntt[K][N],
                               const unsigned char seed[SEED_LEN])
{
    poly_t tmp;
    int j, c;
    for (j = 0; j < K; j++) {
        sample_uniform_poly(&tmp, seed, 0, (unsigned char)j);
        for (c = 0; c < N; c++) A0_ntt[j][c] = tmp.c[c];
        ntt_inplace(A0_ntt[j]);
    }
}

/* ── Piste 5: batch NTT of all K² polynomials of rho(s) in one
 * level-interleaved pass (shared zeta loading across K² polys). */
static void ntt_rho_batch(int32_t rho_ntt[K][K][N], const mat_t *rho_s)
{
    int l, j, c;
    for (l = 0; l < K; l++)
        for (j = 0; j < K; j++)
            for (c = 0; c < N; c++)
                rho_ntt[l][j][c] = rho_s->e[l][j].c[c];
    ntt_inplace_batch((int32_t (*)[N])rho_ntt, K * K);
}

/* ── Piste 3+5: pointwise multiply two pre-NTT operands, then K invNTTs.
 * Both row_ntt and rho_ntt are already in NTT domain — no forward NTTs here. */
static void row_mul_rho_ntt(poly_t result[K],
                             int32_t row_ntt[K][N],
                             int32_t rho_ntt[K][K][N])
{
    int j, c, m;
    for (j = 0; j < K; j++) {
        int32_t acc[N];
        for (c = 0; c < N; c++) {
            int32_t s = ntt_mul(row_ntt[0][c], rho_ntt[0][j][c]);
            for (m = 1; m < K; m++)
                s = ntt_add(s, ntt_mul(row_ntt[m][c], rho_ntt[m][j][c]));
            acc[c] = s;
        }
        invntt_inplace(acc);
        for (c = 0; c < N; c++) result[j].c[c] = acc[c];
    }
}

/* ── Piste 1+B: expand coins with e' as a row of K polys (not K×K matrix).
 * Nonce layout: s'→0..k-1, e'_row→k..2k-1, e''_row→2k..3k-1, ebar→3k. */
static void expand_coins_row(algebra_t *s_prime, poly_t e_prime_row[K],
                              poly_t e_pp_row[K], int8_t ebar[N_KEY],
                              const unsigned char coins[COINS_LEN])
{
    int j;
    sample_secret(s_prime, coins, 0);
    for (j = 0; j < K; j++)
        sample_cbd_poly(&e_prime_row[j], coins, (unsigned char)(K + j));
    for (j = 0; j < K; j++)
        sample_cbd_poly(&e_pp_row[j], coins, (unsigned char)(2 * K + j));
    sample_ebar_flat(ebar, coins, (unsigned char)(3 * K));
}

/* ---- Compress / Decompress (Section "Preliminaries") ------------------- *
 *   Compress(x,d)   = floor(2^d x / q) mod 2^d,
 *   Decompress(c,d) = round(q c / 2^d). */
static uint32_t compress_coef(int32_t x, int d)
{
	uint64_t num = ((uint64_t)(uint32_t)x << d) + (uint32_t)Q / 2u;
	uint64_t v   = num / (uint32_t)Q;
	return (uint32_t)(v & (((uint64_t)1 << d) - 1));
}

static int32_t decompress_coef(uint32_t y, int d)
{
	uint64_t num = (uint64_t)(uint32_t)Q * y + ((uint64_t)1 << (d - 1));
	uint64_t v   = num >> d;
	return (int32_t)v;
}

/* ---- Pack / unpack a compressed 1 x k row (k polys, coef order j,c) ----- */
static void pack_row_d(unsigned char *out, size_t out_len,
                       const poly_t row[K], int d)
{
	memset(out, 0, out_len);
	size_t coef = 0;
	for (int j = 0; j < K; j++)
		for (int c = 0; c < N; c++)
			dbits_write(out, coef++, compress_coef(row[j].c[c], d), d);
}

static void unpack_row_d(poly_t row[K], const unsigned char *in, int d)
{
	size_t coef = 0;
	for (int j = 0; j < K; j++)
		for (int c = 0; c < N; c++)
			row[j].c[c] = decompress_coef(dbits_read(in, coef++, d), d);
}

/* ---- Pack / unpack the ternary secret s (2 bits/coef) ------------------ *
 * coefficient codes:  0 -> 0,  1 -> 1,  Q-1 (i.e. -1) -> 3 (binary 11). */
static void pack_s_alg(unsigned char *out, const algebra_t *u)
{
	memset(out, 0, S_BYTES);
	size_t coef = 0;
	for (int v = 0; v < K; v++)
		for (int i = 0; i < N; i++) {
			uint32_t code;
			int32_t c = u->u[v].c[i];
			if      (c == 0)    code = 0;
			else if (c == 1)    code = 1;
			else /* c == Q-1 */ code = 3;
			dbits_write(out, coef++, code, 2);
		}
}

static void unpack_s_alg(algebra_t *u, const unsigned char *in)
{
	size_t coef = 0;
	for (int v = 0; v < K; v++)
		for (int i = 0; i < N; i++) {
			uint32_t code = dbits_read(in, coef++, 2);
			u->u[v].c[i] = (code == 0) ? 0
			             : (code == 1) ? 1
			             :                (Q - 1);
		}
}

/* ====================================================================
 * Reconciliation kernel (Definition 4): randomized doubling over Z_{2q}.
 * ==================================================================== */

/* b(vbar) = floor(vbar/q) mod 2  (raw key bit),  vbar in [0,2q). */
static int b_val(int32_t vbar)
{
	return (int)((uint32_t)vbar / (uint32_t)Q) & 1;
}

/* c(vbar) = floor(2 vbar/q) mod 2  (cross-rounding/hint bit),  vbar in [0,2q). */
static int c_val(int32_t vbar)
{
	return (int)((2u * (uint32_t)vbar) / (uint32_t)Q) & 1;
}

/* rec(wbar, c_bit) = b(v*): v* nearest point in {x in [0,2q): c(x)=c_bit} to
 * wbar, ties toward 0.  Key bit is 1 exactly on the open interval (3q/4,7q/4)
 * after shifting the c-arc to canonical position. */
static int rec_bit(int32_t wbar, int c_bit)
{
	int32_t twoq = 2 * (int32_t)Q;
	int32_t w = wbar - c_bit * ((int32_t)Q / 2);
	w %= twoq;
	if (w < 0) w += twoq;
	int32_t b3 = (3 * (int32_t)Q) / 4;
	int32_t b7 = (7 * (int32_t)Q) / 4;
	return (w > b3 && w < b7) ? 1 : 0;
}

/* Compact PExt(r_row; ebar) -> (h, k): over the first N_KEY coefficients of the
 * 1 x k row r (flattened coef idx -> poly j=idx/N, coefficient c=idx%N),
 * vbar = (2v - ebar) mod 2q; emit hint h=c(vbar), raw key k=b(vbar).  Bits are
 * stored LSB-first in flattened coefficient order. */
static void pext_row(unsigned char hint[HINT_BYTES],
                     unsigned char key_bits[HINT_BYTES],
                     const poly_t r_row[K], const int8_t ebar[N_KEY])
{
	int32_t twoq = 2 * (int32_t)Q;
	memset(hint, 0, HINT_BYTES);
	memset(key_bits, 0, HINT_BYTES);
	for (int idx = 0; idx < N_KEY; idx++) {
		int j = idx / N, c = idx % N;
		int32_t v = r_row[j].c[c];               /* in [0,q) */
		int32_t vbar = (2 * v - (int32_t)ebar[idx]) % twoq;
		if (vbar < 0) vbar += twoq;
		bit_set(hint,     idx, c_val(vbar));
		bit_set(key_bits, idx, b_val(vbar));
	}
}

/* Compact PRec(r_row, h) -> k': over the first N_KEY coefficients w of the
 * 1 x k row r with hint bit h, emit rec(2w, h). */
static void prec_row(unsigned char key_bits[HINT_BYTES],
                     const unsigned char hint[HINT_BYTES],
                     const poly_t r_row[K])
{
	int32_t twoq = 2 * (int32_t)Q;
	memset(key_bits, 0, HINT_BYTES);
	for (int idx = 0; idx < N_KEY; idx++) {
		int j = idx / N, c = idx % N;
		int32_t w = r_row[j].c[c];               /* in [0,q) */
		int32_t wbar = (2 * w) % twoq;
		bit_set(key_bits, idx, rec_bit(wbar, bit_get(hint, idx)));
	}
}

/* ====================================================================
 * NAIBI-compact-PKE-OTP (CPA-secure underlying PKE)
 * ==================================================================== */

/* KeyGen: A = XOF(seed_A); s <- chi^k, e <- chi^{k x k}; t = A rho(s) + e;
 * pk = seed_A || Compress(t[0,:], d_t) (only row 0 is published). */
/* KeyGen — pistes 1+3+5:
 *   3: expand only row 0 of A, directly in NTT form (K samples, not K²).
 *   1: e is a row of K polys (row 0 of the error matrix suffices).
 *   5: batch NTT of rho(s) in one shared-zeta pass. */
static void pke_core_keygen(unsigned char pk[PK_BYTES],
                            unsigned char s_packed[S_BYTES],
                            const unsigned char seedA[SEED_LEN],
                            const unsigned char s_seed[32],
                            const unsigned char e_seed[32])
{
	/* Piste 3 */
	int32_t A0_ntt[K][N];
	expand_a_row0_ntt(A0_ntt, seedA);

	algebra_t s;
	sample_secret(&s, s_seed, 0);

	/* Piste 1: sample only K error polys (row 0 of E) */
	poly_t e_row[K];
	int j;
	for (j = 0; j < K; j++)
		sample_cbd_poly(&e_row[j], e_seed, (unsigned char)j);

	/* Piste 5: batch NTT of rho(s) */
	mat_t Rs;
	rho_to_mat(&Rs, &s);
	int32_t rho_ntt[K][K][N];
	ntt_rho_batch(rho_ntt, &Rs);

	/* tau_row = A[0] x rho(s) + e_row */
	poly_t tau_row[K];
	row_mul_rho_ntt(tau_row, A0_ntt, rho_ntt);
	for (j = 0; j < K; j++)
		poly_add(&tau_row[j], &tau_row[j], &e_row[j]);

	memcpy(pk, seedA, SEED_LEN);
	pack_row_d(pk + SEED_LEN, T_ROW_BYTES, tau_row, D_T);
	pack_s_alg(s_packed, &s);
}


/* ====================================================================
 * NAIBI-compact-KEM (FO!perp with implicit rejection)
 * ==================================================================== */


/* NI-DH-ES message: ū_A (U_ROW_BYTES) || h_A (HINT_BYTES).  No XOR mask. */
#define ES_MSG_BYTES (U_ROW_BYTES + HINT_BYTES)

/* KDF for Algorithm 4 (NI-DH-ES):
 *   ss = XOF("NAIBI-KDF" || k_bits || u_bar || pkb, SS_LEN).
 * Matches the Python reference oracle. */
static void es_kdf(unsigned char *ss,
                   const unsigned char key_bits[HINT_BYTES],
                   const unsigned char *u_bar,
                   const unsigned char *pkb)
{
	static const unsigned char tag[] = "NAIBI-KDF";
	const size_t tag_len = sizeof(tag) - 1;
	const size_t total   = tag_len + HINT_BYTES + U_ROW_BYTES + PK_BYTES;
	unsigned char *buf   = (unsigned char *)malloc(total);
	size_t off = 0;
	memcpy(buf + off, tag,      tag_len);     off += tag_len;
	memcpy(buf + off, key_bits, HINT_BYTES);  off += HINT_BYTES;
	memcpy(buf + off, u_bar,    U_ROW_BYTES); off += U_ROW_BYTES;
	memcpy(buf + off, pkb,      PK_BYTES);
	XOF(buf, total, ss, SS_LEN);
	free(buf);
}


/* KeyGen: draws seed_A, secret/error seeds, and z from the DRNG;
 * produces pk = seed_A || Compress(t, d_t) and sk = pack(s) || pk || H(pk) || z.
 * Used by kex_init_b to generate B's static long-term key pair. */
static int naibi_kem_keygen(unsigned char *pk, unsigned long long *pk_len_bytes,
               unsigned char *sk, unsigned long long *sk_len_bytes)
{
	unsigned char seedA[SEED_LEN], s_seed[32], e_seed[32], z[Z_LEN];

	if (get_random_number(&drng_algorithm, seedA,  (unsigned long long)SEED_LEN * 8ULL)) return -2;
	if (get_random_number(&drng_algorithm, s_seed, 32ULL * 8ULL)) return -2;
	if (get_random_number(&drng_algorithm, e_seed, 32ULL * 8ULL)) return -2;

	unsigned char s_packed[S_BYTES];
	pke_core_keygen(pk, s_packed, seedA, s_seed, e_seed);

	if (get_random_number(&drng_algorithm, z, (unsigned long long)Z_LEN * 8ULL)) return -2;

	unsigned char h_pk[32];
	H32(pk, PK_BYTES, h_pk);

	/* sk = pack(s) || pk || H(pk) || z */
	unsigned char *p = sk;
	memcpy(p, s_packed, S_BYTES); p += S_BYTES;
	memcpy(p, pk,       PK_BYTES); p += PK_BYTES;
	memcpy(p, h_pk,     32);       p += 32;
	memcpy(p, z,        Z_LEN);

	*pk_len_bytes = PK_BYTES;
	*sk_len_bytes = SK_BYTES;
	return 0;
}


/* ====================================================================
 * NAIBI-KEX-ES : non-interactive ephemeral-static key exchange (NI-DH-ES)
 *
 * Algorithm 4 (direct reconciliation, one-pass):
 *
 *      Initiator A (ephemeral)              Responder B (static long-term)
 *      -----------------------              ------------------------------
 *                                    (pkB, skB) <- KEM.KeyGen()
 *      coins  <- random(32)
 *      (s',e',e'',ebar) <- expand_coins(coins)
 *      ū_A  = Compress(A[0]*ρ(s')+e', d_u)
 *      h_A, k_A = PExt(τ'_B*ρ(s')+e''; ebar)
 *      K_A = KDF(k_A || ū_A || pkB)
 *      m1 = (ū_A, h_A)  --- m1 --->
 *                                    u'_A = Decompress(ū_A, d_u)
 *                                    k_B  = PRec(u'_A*ρ(s_B), h_A)
 *                                    K_B  = KDF(k_B || ū_A || pkB)
 *
 * B is implicitly authenticated; A is anonymous.
 *
 * Buffer sizes:
 *     kex_get_pk_len_bytes()  = PK_BYTES    (B's long-term public key)
 *     kex_get_sk_len_bytes()  = SK_BYTES    (B's long-term secret key)
 *     kex_get_sta_len_bytes() = SS_LEN      (A stores K_A)
 *     kex_get_stb_len_bytes() = 0           (B has no intermediate state)
 *     kex_get_total_msg_len_bytes() = ES_MSG_BYTES = U_ROW_BYTES + HINT_BYTES
 * ==================================================================== */

/* Self-defined error codes (must be in the range -1 .. -99). */
#define KEX_ERR_KEYGEN  -10
#define KEX_ERR_ENCAPS  -11
#define KEX_ERR_DECAPS  -12

unsigned long long kex_get_passes_num()       { return 1; }

/* B has a static long-term key pair; A is anonymous. */
unsigned long long kex_get_pk_len_bytes()     { return PK_BYTES; }
unsigned long long kex_get_sk_len_bytes()     { return SK_BYTES; }

/* A's state holds K_A (SS_LEN bytes); B has no intermediate state. */
unsigned long long kex_get_sta_len_bytes()    { return SS_LEN; }
unsigned long long kex_get_stb_len_bytes()    { return 0; }

unsigned long long kex_get_ss_len_bytes()     { return SS_LEN; }

/* Single message: ū_A || h_A (no XOR mask). */
unsigned long long kex_get_total_msg_len_bytes() { return ES_MSG_BYTES; }

/* A is anonymous: no long-term key setup. */
int kex_init_a(
	unsigned char *pka, unsigned long long *pka_len_bytes,
	unsigned char *ska, unsigned long long *ska_len_bytes,
	unsigned char *sta, unsigned long long *sta_len_bytes)
{
	(void)pka; (void)ska; (void)sta;
	*pka_len_bytes = 0;
	*ska_len_bytes = 0;
	*sta_len_bytes = 0;
	return 0;
}

/* B generates its static long-term key pair via KEM.KeyGen (same format). */
int kex_init_b(
	unsigned char *pkb, unsigned long long *pkb_len_bytes,
	unsigned char *skb, unsigned long long *skb_len_bytes,
	unsigned char *stb, unsigned long long *stb_len_bytes)
{
	(void)stb;
	if (naibi_kem_keygen(pkb, pkb_len_bytes, skb, skb_len_bytes))
		return KEX_ERR_KEYGEN;
	*stb_len_bytes = 0;
	return 0;
}

/* Pass 1 (Algorithm 4, Alice, AVX2): sample ephemeral keys; compute ū_A and h_A;
 * derive K_A = KDF(k_A || ū_A || pkb); cache K_A in sta.  m1 = (ū_A, h_A). */
int kex_generate_pass1_msg_a(
	unsigned char *ska, unsigned long long ska_len_bytes,
	unsigned char *pkb, unsigned long long pkb_len_bytes,
	unsigned char *sta, unsigned long long *sta_len_bytes,
	unsigned char *m1,  unsigned long long *m1_len_bytes)
{
	(void)ska; (void)ska_len_bytes;
	if (pkb_len_bytes != PK_BYTES) return -2;

	unsigned char coins[COINS_LEN];
	if (get_random_number(&drng_algorithm, coins, (unsigned long long)COINS_LEN * 8ULL))
		return KEX_ERR_ENCAPS;

	/* Piste 3: expand A row 0 in NTT form */
	int32_t A0_ntt[K][N];
	expand_a_row0_ntt(A0_ntt, pkb);

	poly_t tau_row[K];
	unpack_row_d(tau_row, pkb + SEED_LEN, D_T);   /* τ'_B = Decompress(τ̂_B, d_t) */

	algebra_t s_prime;
	poly_t e_prime_row[K], e_pp_row[K];
	int8_t ebar[N_KEY];
	expand_coins_row(&s_prime, e_prime_row, e_pp_row, ebar, coins);

	/* Piste 5: batch NTT of ρ(s') — reused for both products */
	mat_t Rs_prime;
	rho_to_mat(&Rs_prime, &s_prime);
	int32_t rho_ntt[K][K][N];
	ntt_rho_batch(rho_ntt, &Rs_prime);

	/* ū_A = Compress(A[0]*ρ(s')+e', d_u) */
	poly_t u_row[K];
	row_mul_rho_ntt(u_row, A0_ntt, rho_ntt);
	int j;
	for (j = 0; j < K; j++)
		poly_add(&u_row[j], &u_row[j], &e_prime_row[j]);
	unsigned char *u_bar = m1;
	pack_row_d(u_bar, U_ROW_BYTES, u_row, D_U);

	/* Pre-NTT τ'_B for second product */
	int32_t tau_ntt[K][N];
	int l, c;
	for (l = 0; l < K; l++)
		for (c = 0; c < N; c++) tau_ntt[l][c] = tau_row[l].c[c];
	ntt_inplace_batch(tau_ntt, K);

	/* r_A = τ'_B*ρ(s')+e'' (hint on the ephemeral secret) */
	poly_t r_row[K];
	row_mul_rho_ntt(r_row, tau_ntt, rho_ntt);
	for (j = 0; j < K; j++)
		poly_add(&r_row[j], &r_row[j], &e_pp_row[j]);

	/* (h_A, k_A) = PExt(r_row; ebar) */
	unsigned char key_bits[HINT_BYTES];
	unsigned char *h_A = m1 + U_ROW_BYTES;
	pext_row(h_A, key_bits, r_row, ebar);

	/* K_A = KDF(k_A || ū_A || pkb); sta = K_A */
	es_kdf(sta, key_bits, u_bar, pkb);
	*sta_len_bytes = SS_LEN;
	*m1_len_bytes  = ES_MSG_BYTES;
	return 1;   /* protocol finished (one pass) */
}

/* Stubs: never reached in a one-pass protocol; provided so the driver links. */
int kex_generate_pass2_msg_b(
	unsigned char *skb, unsigned long long skb_len_bytes,
	unsigned char *pka, unsigned long long pka_len_bytes,
	unsigned char *m1,  unsigned long long m1_len_bytes,
	unsigned char *stb, unsigned long long *stb_len_bytes,
	unsigned char *m2,  unsigned long long *m2_len_bytes)
{
	(void)skb; (void)skb_len_bytes; (void)pka; (void)pka_len_bytes;
	(void)m1; (void)m1_len_bytes; (void)stb; (void)m2;
	*stb_len_bytes = 0;
	*m2_len_bytes  = 0;
	return 1;
}

int kex_generate_pass3_msg_a(
	unsigned char *ska, unsigned long long ska_len_bytes,
	unsigned char *pkb, unsigned long long pkb_len_bytes,
	unsigned char *m2,  unsigned long long m2_len_bytes,
	unsigned char *sta, unsigned long long *sta_len_bytes,
	unsigned char *m3,  unsigned long long *m3_len_bytes)
{
	(void)ska; (void)ska_len_bytes; (void)pkb; (void)pkb_len_bytes;
	(void)m2; (void)m2_len_bytes; (void)sta; (void)m3;
	*sta_len_bytes = 0;
	*m3_len_bytes  = 0;
	return 1;
}

/* A's shared secret was computed during pass 1; copy it out. */
int kex_derive_ss_a(
	unsigned char *ska, unsigned long long ska_len_bytes,
	unsigned char *pkb, unsigned long long pkb_len_bytes,
	unsigned char *mb,  unsigned long long mb_len_bytes,
	unsigned char *sta, unsigned long long sta_len_bytes,
	unsigned char *ssa, unsigned long long *ssa_len_bytes)
{
	(void)ska; (void)ska_len_bytes; (void)pkb; (void)pkb_len_bytes;
	(void)mb; (void)mb_len_bytes;

	memcpy(ssa, sta, (size_t)sta_len_bytes);
	*ssa_len_bytes = sta_len_bytes;
	return 0;
}

/* Bob (Algorithm 4, AVX2): parse m1=(ū_A,h_A); compute r_B = Decomp(ū_A)*ρ(s_B);
 * k_B = PRec(r_B, h_A); K_B = KDF(k_B || ū_A || pkb). */
int kex_derive_ss_b(
	unsigned char *skb, unsigned long long skb_len_bytes,
	unsigned char *pka, unsigned long long pka_len_bytes,
	unsigned char *ma,  unsigned long long ma_len_bytes,
	unsigned char *stb, unsigned long long stb_len_bytes,
	unsigned char *ssb, unsigned long long *ssb_len_bytes)
{
	(void)pka; (void)pka_len_bytes; (void)stb; (void)stb_len_bytes;
	if (skb_len_bytes != SK_BYTES)     return -2;
	if (ma_len_bytes  != ES_MSG_BYTES) return -2;

	const unsigned char *s_packed = skb;
	const unsigned char *pkb      = skb + S_BYTES;
	const unsigned char *u_bar    = ma;
	const unsigned char *h_A      = ma + U_ROW_BYTES;

	/* u'_A = Decompress(ū_A, d_u) */
	poly_t u_row[K];
	unpack_row_d(u_row, u_bar, D_U);

	/* r_B = u'_A*ρ(s_B) (AVX2: batch NTT of ρ(s) and u'_A) */
	algebra_t s;
	unpack_s_alg(&s, s_packed);
	mat_t Rs;
	rho_to_mat(&Rs, &s);
	int32_t rho_ntt[K][K][N];
	ntt_rho_batch(rho_ntt, &Rs);
	int32_t u_ntt[K][N];
	int l, ci;
	for (l = 0; l < K; l++)
		for (ci = 0; ci < N; ci++) u_ntt[l][ci] = u_row[l].c[ci];
	ntt_inplace_batch(u_ntt, K);
	poly_t r_row[K];
	row_mul_rho_ntt(r_row, u_ntt, rho_ntt);

	/* k_B = PRec(r_B, h_A) */
	unsigned char key_bits[HINT_BYTES];
	prec_row(key_bits, h_A, r_row);

	/* K_B = KDF(k_B || ū_A || pkb) */
	es_kdf(ssb, key_bits, u_bar, pkb);
	*ssb_len_bytes = SS_LEN;
	return 0;
}
