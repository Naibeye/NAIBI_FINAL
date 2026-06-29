/*
NAIBI-compact KEM Reference Implementation (compact / one-row variant).

This file implements the compact NAIBI-KEM exactly as specified in the
compact-version specification "NAIBI-Compact" (NAIBI-Compact.tex), the one-row
analogue of the full scheme in NAIBI-Full.tex.  Instead of publishing the full
k x k matrix t, each party publishes only row 0:

    tau_hat = Compress( (A rho(s) + e)[0,:], d_t )   (k polys, e <- chi^{k x k})

dividing |pk| and |ct| by ~k while keeping the same lattice profile and noise
budget.  The reconciliation hint is fixed at N_KEY = 256 bits = 32 bytes at
every level (the shared secret is 256 bits, derived from the first N_KEY
coefficients of the 1 x k compact DH product).

Everything else is identical to the full reference (NAIBI-Full), in particular:

  * Reconciliation kernel (Definition 4): exactly-uniform Peikert randomized
    doubling  dbl(v)=2v-ebar, ebar in {-1,0,1} (Pr[0]=1/2, Pr[+-1]=1/4),
    b(vbar)=floor(vbar/q) mod 2, c(vbar)=floor(2vbar/q) mod 2, rec(2w,c).
  * Fresh reconciliation error e'' (Remark 5) added on the encryption (hint-
    emitting) side before PExt.
  * Coin expansion (s', e', e'', ebar) <- XOF(coins), deterministic in coins,
    so the FO!perp re-encryption check reproduces the ciphertext bit-for-bit.
  * Hash suite: Hash=SHA3-256, G=SHA3-512 (split), KDF=SHAKE-256, XOF=SHAKE-128,
    instantiated by the ICCS SM3-based placeholders (sm3hash / pseudoXOF).

Compact byte layouts (canonical, matching naibi_py/naibi_compact.py):
    pk = seed_A(32) || Compress(t[0,:], d_t)          (k polys at d_t bits/coef)
    sk = pack(s)    || pk || H(pk)(32) || z(32)        (FO!perp secret key)
    ct = Compress(u[0,:], d_u) || c(32) || pack(h)     (h is N_KEY = 256 bits)

Parameter sets (Table "NAIBI parameter sets"):
    NAIBI_LEVEL == 1 -> NAIBI-compact-I    k=2, n=512,  q=19457, eta=1, d_t=11, d_u=11  (NGCC-128)
    NAIBI_LEVEL == 5 -> NAIBI-compact-V    k=2, n=1024, q=40961, eta=1, d_t=12, d_u=12  (NGCC-256)
    NAIBI_LEVEL == 7 -> NAIBI-compact-512  k=2, n=2048, q=40961, eta=1, d_t=13, d_u=13  (NGCC-512)
Compact sizes:  |pk| = 32 + k n d_t/8,  |ct| = k n d_u/8 + 32 + 32,
                |sk| = k n/4 + |pk| + 64.

This reference uses an exact negacyclic NTT (ntt_inline.h, portable C99) for
R_q multiplication.  Fix A: keygen/enc compute row 0 of t/u directly via
row_mul_rho; Fix B: coin expansion uses compact 1 x k rows for e'/e'';
Fix C: keygen resamples s until invertible in A_alpha (via NTT norm check).
*/

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "auxfunc.h"
#include "ntt_inline.h"   /* negacyclic 16-bit Montgomery NTT */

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
#define MSG_LEN   64            /* NGCC-512: 512-bit message space */
#define SS_LEN    64
#define SEED_LEN  32
#define COINS_LEN 32
#define Z_LEN     64            /* NGCC-512: 512-bit reject secret */
#define KBAR_LEN  64            /* NGCC-512: 512-bit FO seed (Kbar/z) */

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
#define CT_BYTES         (U_ROW_BYTES + MSG_LEN + HINT_BYTES)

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

/* Compact DH product: row_vec (1 x k) x rho_s (k x k) -> result (1 x k).
 *   result[j] = sum_l row[l] * rho_s[l][j]   (the row-0 analogue of mat_mul). */
static void row_mul_rho(poly_t result[K], const poly_t row[K],
                        const mat_t *rho_s)
{
	int32_t row_ntt[K][N], b_ntt[K][K][N];
	for (int l = 0; l < K; l++) {
		for (int c = 0; c < N; c++) row_ntt[l][c] = row[l].c[c];
		ntt_inplace(row_ntt[l]);
	}
	for (int l = 0; l < K; l++)
		for (int j = 0; j < K; j++) {
			for (int c = 0; c < N; c++) b_ntt[l][j][c] = rho_s->e[l][j].c[c];
			ntt_inplace(b_ntt[l][j]);
		}
	for (int j = 0; j < K; j++) {
		int32_t acc[N];
		for (int c = 0; c < N; c++) {
			int32_t s = ntt_mul(row_ntt[0][c], b_ntt[0][j][c]);
			for (int m = 1; m < K; m++)
				s = ntt_add(s, ntt_mul(row_ntt[m][c], b_ntt[m][j][c]));
			acc[c] = s;
		}
		invntt_inplace(acc);
		for (int c = 0; c < N; c++) result[j].c[c] = acc[c];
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

/* Coin expansion (Algorithm 7, compact one-row variant):
 *   (s', e', e'', ebar) <- XOF(coins), all deterministic in coins.
 *   Fix B: compact nonce layout — e' and e'' are 1 x k rows (k polynomials
 *   each), matching Algorithm 7 which specifies e', e'' in R_q^{1 x k}:
 *     0     .. k-1   -> s'   (ephemeral secret in A_alpha)
 *     k     .. 2k-1  -> e'   (ephemeral error row, e' in R_q^{1 x k})
 *     2k    .. 3k-1  -> e''  (fresh recon. error row, e'' in R_q^{1 x k})
 *     3k             -> ebar (N_KEY randomized-doubling bits) */
static void expand_coins(algebra_t *s_prime, poly_t e_prime_row[K],
                         poly_t e_pp_row[K], int8_t ebar[N_KEY],
                         const unsigned char coins[COINS_LEN])
{
	sample_secret(s_prime, coins, 0);
	for (int j = 0; j < K; j++)
		sample_cbd_poly(&e_prime_row[j], coins, (unsigned char)(K + j));
	for (int j = 0; j < K; j++)
		sample_cbd_poly(&e_pp_row[j], coins, (unsigned char)(2 * K + j));
	sample_ebar_flat(ebar, coins, (unsigned char)(3 * K));
}

/* ---- System matrix A (full k*k uniform matrix in M_k(R_q)) ------------- */
static void expand_a(mat_t *A, const unsigned char seed[SEED_LEN])
{
	for (unsigned char i = 0; i < K; i++)
		for (unsigned char j = 0; j < K; j++)
			sample_uniform_poly(&A->e[i][j], seed, i, j);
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

/* Fix C: s invertible in A_alpha = R_q[y]/(y^k - alpha) (k=2) iff every NTT
 * slot of the norm N(s) = s[0]^2 - alpha*s[1]^2 is nonzero in R_q.
 * Prob. of non-invertibility <= n/q^k ~ 2^{-20}; resampling almost never fires. */
static int is_invertible_A_alpha(const algebra_t *s)
{
	int32_t s0[N], s1[N];
	for (int i = 0; i < N; i++) { s0[i] = s->u[0].c[i]; s1[i] = s->u[1].c[i]; }
	ntt_inplace(s0);
	ntt_inplace(s1);
	int32_t alpha_m = to_mont_16(ALPHA);
	for (int i = 0; i < N; i++) {
		int32_t s0sq      = ntt_mul(s0[i], s0[i]);
		int32_t s1sq      = ntt_mul(s1[i], s1[i]);
		int32_t alpha_s1sq = ntt_mul(alpha_m, s1sq);
		if (mod_q((int64_t)s0sq - alpha_s1sq) == 0) return 0;
	}
	return 1;
}

/* KeyGen (Algorithm 1): A = XOF(seed_A); s <- chi^k invertible in A_alpha
 * (Fix C); e <- chi^{1 x k} (Fix A); tau_hat = Compress(A[0]*rho(s)+e, d_t). */
static void pke_core_keygen(unsigned char pk[PK_BYTES],
                            unsigned char s_packed[S_BYTES],
                            const unsigned char seedA[SEED_LEN],
                            const unsigned char s_seed[32],
                            const unsigned char e_seed[32])
{
	mat_t A;
	expand_a(&A, seedA);

	/* Fix C: resample s until invertible in A_alpha (Algorithm 1, line 2). */
	algebra_t s;
	unsigned char s_nonce = 0;
	while (1) {
		sample_secret(&s, s_seed, s_nonce);
		if (is_invertible_A_alpha(&s)) break;
		s_nonce = (unsigned char)(s_nonce + K);
	}

	/* Fix A: compute only row 0 of t = A*rho(s)+e (Algorithm 1).
	 * e is a 1 x k row; nonces 0..k-1 from e_seed match row 0 of chi^{k x k}. */
	mat_t Rs;
	rho_to_mat(&Rs, &s);
	poly_t e_row[K];
	for (int j = 0; j < K; j++)
		sample_cbd_poly(&e_row[j], e_seed, (unsigned char)j);
	poly_t tau_row[K];
	row_mul_rho(tau_row, A.e[0], &Rs);
	for (int j = 0; j < K; j++)
		poly_add(&tau_row[j], &tau_row[j], &e_row[j]);

	memcpy(pk, seedA, SEED_LEN);
	pack_row_d(pk + SEED_LEN, T_ROW_BYTES, tau_row, D_T);

	pack_s_alg(s_packed, &s);
}

/* Enc(pk, m; coins): deterministic encryption with coins -> (s',e',e'',ebar).
 *   u_row = A[0]*rho(s') + e'_row;               (Fix A+B: row 0 only)
 *   r_row = t'[0,:] x rho(s') + e''_row;         (compact 1 x k DH product)
 *   (h,k) = PExt(r_row; ebar);  K = Hash(k);  c = m XOR K;
 *   ct = Compress(u_row,d_u) || c || pack(h). */
static void pke_core_enc(unsigned char ct[CT_BYTES],
                         const unsigned char pk[PK_BYTES],
                         const unsigned char m[MSG_LEN],
                         const unsigned char coins[COINS_LEN])
{
	mat_t A;
	expand_a(&A, pk);

	poly_t tau_row[K];
	unpack_row_d(tau_row, pk + SEED_LEN, D_T);            /* t' row 0 */

	algebra_t s_prime;
	poly_t e_prime_row[K];
	poly_t e_pp_row[K];
	int8_t ebar[N_KEY];
	expand_coins(&s_prime, e_prime_row, e_pp_row, ebar, coins);

	mat_t Rs_prime;
	rho_to_mat(&Rs_prime, &s_prime);

	/* Fix A+B: row 0 of u = A*rho(s')+e' computed directly (Algorithm 7). */
	poly_t u_row[K];
	row_mul_rho(u_row, A.e[0], &Rs_prime);
	for (int j = 0; j < K; j++)
		poly_add(&u_row[j], &u_row[j], &e_prime_row[j]);

	/* r_row = t'[0,:] x rho(s') + e''_row  (fresh recon. error, Remark 5). */
	poly_t r_row[K];
	row_mul_rho(r_row, tau_row, &Rs_prime);
	for (int j = 0; j < K; j++)
		poly_add(&r_row[j], &r_row[j], &e_pp_row[j]);

	unsigned char hint[HINT_BYTES];
	unsigned char key_bits[HINT_BYTES];
	pext_row(hint, key_bits, r_row, ebar);

	unsigned char K_otp[MSG_LEN];
	XOF(key_bits, HINT_BYTES, K_otp, MSG_LEN);

	pack_row_d(ct, U_ROW_BYTES, u_row, D_U);
	for (int i = 0; i < MSG_LEN; i++)
		ct[U_ROW_BYTES + i] = m[i] ^ K_otp[i];
	memcpy(ct + U_ROW_BYTES + MSG_LEN, hint, HINT_BYTES);
}

/* Dec(sk=s, ct): u'_row = Decompress(bar_u,d_u); r_row = u'_row x rho(s);
 * k' = PRec(r_row, h); K' = Hash(k'); m' = c XOR K'. */
static void pke_core_dec(unsigned char m[MSG_LEN],
                         const unsigned char s_packed[S_BYTES],
                         const unsigned char ct[CT_BYTES])
{
	poly_t u_row[K];
	unpack_row_d(u_row, ct, D_U);

	algebra_t s;
	unpack_s_alg(&s, s_packed);
	mat_t Rs;
	rho_to_mat(&Rs, &s);

	poly_t r_row[K];
	row_mul_rho(r_row, u_row, &Rs);

	const unsigned char *c    = ct + U_ROW_BYTES;
	const unsigned char *hint = ct + U_ROW_BYTES + MSG_LEN;

	unsigned char key_bits[HINT_BYTES];
	prec_row(key_bits, hint, r_row);

	unsigned char K_otp[MSG_LEN];
	XOF(key_bits, HINT_BYTES, K_otp, MSG_LEN);

	for (int i = 0; i < MSG_LEN; i++)
		m[i] = c[i] ^ K_otp[i];
}

/* ====================================================================
 * NAIBI-compact-KEM (FO!perp with implicit rejection)
 * ==================================================================== */

/* G: {0,1}* -> {0,1}^512, split into (Kbar, r) (SHA3-512 placeholder). */
static void G64(unsigned char Kbar[KBAR_LEN], unsigned char coins[COINS_LEN],
                const unsigned char *in, unsigned long long inlen)
{
	unsigned char out[KBAR_LEN + COINS_LEN];
	XOF(in, inlen, out, KBAR_LEN + COINS_LEN);
	memcpy(Kbar,  out,             KBAR_LEN);
	memcpy(coins, out + KBAR_LEN,  COINS_LEN);
}

/* KDF over (sel || H(ct)) -> 64-byte shared secret (SHAKE-256 placeholder),
 * prefixed with the tag "NAIBI-KDF" to match the Python reference oracle. */
static void final_kdf(unsigned char ss[SS_LEN],
                      const unsigned char sel[KBAR_LEN],
                      const unsigned char h_ct[32])
{
	static const unsigned char tag[] = "NAIBI-KDF";
	unsigned char buf[(sizeof(tag) - 1) + KBAR_LEN + 32];
	size_t off = 0;
	memcpy(buf + off, tag, sizeof(tag) - 1); off += sizeof(tag) - 1;
	memcpy(buf + off, sel, KBAR_LEN);              off += KBAR_LEN;
	memcpy(buf + off, h_ct, 32);             off += 32;
	XOF(buf, off, ss, SS_LEN);
}

/* Constant-time inequality test over n bytes: returns 1 if a != b, else 0. */
static int ct_compare_neq(const unsigned char *a, const unsigned char *b, size_t n)
{
	unsigned char diff = 0;
	for (size_t i = 0; i < n; i++)
		diff |= (unsigned char)(a[i] ^ b[i]);
	return diff != 0;
}

/* ---- Public KEM interface --------------------------------------------- */
unsigned long long kem_get_pk_len_bytes() { return PK_BYTES; }
unsigned long long kem_get_sk_len_bytes() { return SK_BYTES; }
unsigned long long kem_get_ss_len_bytes() { return SS_LEN; }
unsigned long long kem_get_ct_len_bytes() { return CT_BYTES; }

/* KeyGen (FO!perp): draws seed_A, secret/error seeds and z from the DRNG;
 * sk = pack(s) || pk || H(pk) || z. */
int kem_keygen(unsigned char *pk, unsigned long long *pk_len_bytes,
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

/* Encaps. */
int kem_enc(unsigned char *pk, unsigned long long pk_len_bytes,
            unsigned char *ss, unsigned long long *ss_len_bytes,
            unsigned char *ct, unsigned long long *ct_len_bytes)
{
	if (pk_len_bytes != PK_BYTES) return -2;

	unsigned char m[MSG_LEN];
	if (get_random_number(&drng_algorithm, m, (unsigned long long)MSG_LEN * 8ULL)) return -2;

	unsigned char h_pk[32];
	H32(pk, PK_BYTES, h_pk);

	/* (Kbar, r) = G(m || H(pk)) */
	unsigned char gi[MSG_LEN + 32];
	memcpy(gi,           m,    MSG_LEN);
	memcpy(gi + MSG_LEN, h_pk, 32);
	unsigned char Kbar[KBAR_LEN], coins[COINS_LEN];
	G64(Kbar, coins, gi, sizeof(gi));

	pke_core_enc(ct, pk, m, coins);

	unsigned char h_ct[32];
	H32(ct, CT_BYTES, h_ct);
	final_kdf(ss, Kbar, h_ct);

	*ss_len_bytes = SS_LEN;
	*ct_len_bytes = CT_BYTES;
	return 0;
}

/* Decaps (implicit rejection). */
int kem_dec(unsigned char *sk, unsigned long long sk_len_bytes,
            unsigned char *ct, unsigned long long ct_len_bytes,
            unsigned char *ss, unsigned long long *ss_len_bytes)
{
	if (sk_len_bytes != SK_BYTES) return -2;
	if (ct_len_bytes != CT_BYTES) return -2;

	const unsigned char *s_packed = sk;
	const unsigned char *pk       = sk + S_BYTES;
	const unsigned char *h_pk     = sk + S_BYTES + PK_BYTES;
	const unsigned char *z        = sk + S_BYTES + PK_BYTES + 32;

	unsigned char m_prime[MSG_LEN];
	pke_core_dec(m_prime, s_packed, ct);

	unsigned char gi[MSG_LEN + 32];
	memcpy(gi,           m_prime, MSG_LEN);
	memcpy(gi + MSG_LEN, h_pk,    32);
	unsigned char Kbar_p[KBAR_LEN], coins_p[COINS_LEN];
	G64(Kbar_p, coins_p, gi, sizeof(gi));

	unsigned char ct_prime[CT_BYTES];
	pke_core_enc(ct_prime, pk, m_prime, coins_p);

	unsigned char h_ct[32];
	H32(ct, CT_BYTES, h_ct);

	int neq = ct_compare_neq(ct_prime, ct, CT_BYTES);

	/* Implicit rejection: ss = KDF((neq ? z : Kbar') || H(ct)). */
	unsigned char selected[KBAR_LEN];
	unsigned char mask = (unsigned char)(-neq);   /* 0xFF if neq else 0x00 */
	for (int i = 0; i < KBAR_LEN; i++)
		selected[i] = (unsigned char)((Kbar_p[i] & ~mask) | (z[i] & mask));
	final_kdf(ss, selected, h_ct);

	*ss_len_bytes = SS_LEN;
	return 0;
}

/* ====================================================================
 * NAIBI-compact-PKE-OTP public interface (the CPA-secure PKE)
 *
 * Same pke_core_* primitives; the PKE secret key is just the packed ternary
 * secret s (no FO wrapping), and pke_encrypt takes a caller-supplied 32-byte
 * message.  pk / ct formats are identical to the compact KEM's.
 * ==================================================================== */
unsigned long long pke_get_pk_len_bytes()  { return PK_BYTES; }
unsigned long long pke_get_sk_len_bytes()  { return S_BYTES; }
unsigned long long pke_get_ct_len_bytes()  { return CT_BYTES; }
unsigned long long pke_get_msg_len_bytes() { return MSG_LEN; }

int pke_keygen(unsigned char *pk, unsigned long long *pk_len_bytes,
               unsigned char *sk, unsigned long long *sk_len_bytes)
{
	unsigned char seedA[SEED_LEN], s_seed[32], e_seed[32];
	if (get_random_number(&drng_algorithm, seedA,  (unsigned long long)SEED_LEN * 8ULL)) return -2;
	if (get_random_number(&drng_algorithm, s_seed, 32ULL * 8ULL)) return -2;
	if (get_random_number(&drng_algorithm, e_seed, 32ULL * 8ULL)) return -2;

	pke_core_keygen(pk, sk, seedA, s_seed, e_seed);   /* sk = packed ternary s */
	*pk_len_bytes = PK_BYTES;
	*sk_len_bytes = S_BYTES;
	return 0;
}

int pke_encrypt(unsigned char *pk, unsigned long long pk_len_bytes,
                unsigned char *msg, unsigned long long msg_len_bytes,
                unsigned char *ct, unsigned long long *ct_len_bytes)
{
	if (pk_len_bytes != PK_BYTES) return -2;
	if (msg_len_bytes != MSG_LEN) return -2;

	unsigned char coins[COINS_LEN];
	if (get_random_number(&drng_algorithm, coins, (unsigned long long)COINS_LEN * 8ULL)) return -2;

	pke_core_enc(ct, pk, msg, coins);
	*ct_len_bytes = CT_BYTES;
	return 0;
}

int pke_decrypt(unsigned char *sk, unsigned long long sk_len_bytes,
                unsigned char *ct, unsigned long long ct_len_bytes,
                unsigned char *msg, unsigned long long *msg_len_bytes)
{
	if (sk_len_bytes != S_BYTES) return -2;
	if (ct_len_bytes != CT_BYTES) return -2;

	pke_core_dec(msg, sk, ct);
	*msg_len_bytes = MSG_LEN;
	return 0;
}
