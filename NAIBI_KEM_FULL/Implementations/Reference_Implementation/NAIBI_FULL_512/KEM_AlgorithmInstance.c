/*
NAIBI-KEM Reference Implementation (full / Reference_Implementation).

This file implements NAIBI-KEM exactly as specified in the full-version
specification "NAIBI-Full" (NAIBI-Full.tex), namely:

  * Algebraic core (Section "Algebraic Setting"): the non-split commutative
    algebra A_alpha = R_q[y]/(y^k - alpha), alpha = 3, with the alpha-circulant
    regular representation rho : A_alpha -> M_k(R_q).
  * The reconciliation kernel (Definition 4, "Randomized doubling and
    reconciliation over Z_{2q}"): the *exactly uniform* Peikert doubling
        dbl(v) = 2v - ebar,   ebar in {-1,0,1}, Pr[0]=1/2, Pr[+-1]=1/4,
        b(vbar) = floor(vbar/q) mod 2          (raw key bit),
        c(vbar) = floor(2 vbar/q) mod 2        (cross-rounding / hint bit),
        rec(wbar,c) = b(v*), v* the nearest point with c(v*)=c, ties to 0.
    PExt(R;ebar) emits per coefficient (h=c(vbar), k=b(vbar)); PRec(R,h) emits
    per coefficient rec(2w, h).  This replaces the older "4-quarter" rounding.
  * NAIBI-PKE-OTP (Section "The Underlying CPA-Secure PKE"): hashed-ElGamal
    one-time pad.  Encryption derives s', e', e'', ebar deterministically from
    the coins r and computes
        u = A rho(s') + e',
        (h,k) = PExt(t' rho(s') + e''; ebar),   K = Hash(k),  c = m XOR K,
    transmitting ct = ( Compress(u,d_u), c, h ).  The fresh reconciliation
    error e'' (Remark 5) makes r a genuine MLWE-rho sample.
  * The FO!perp KEM (Section "The KEM via FO", implicit rejection):
        Encaps:  m <- {0,1}^256; (Kbar,r) = G(m || H(pk));
                 ct = Enc(pk,m;r);  ss = KDF(Kbar || H(ct)).
        Decaps:  m' = Dec(sk,ct); (Kbar',r') = G(m' || H(pk));
                 ct' = Enc(pk,m';r'); ss = KDF((ct'==ct ? Kbar' : z) || H(ct)).

Hash suite (Section "Symmetric primitives"):  Hash = SHA3-256, G = SHA3-512
(split into two 256-bit halves), KDF = SHAKE-256, XOF = SHAKE-128.  In this
ICCS reference build those are instantiated by the provided SM3-based
placeholders (sm3hash / pseudoXOF), which will be swapped for the real
primitives later; the algorithm does not depend on their internals.

Parameter sets (Table "NAIBI parameter sets"):
    NAIBI_LEVEL == 1 -> NAIBI-I    k=2, n=512,  q=19457, eta=1, d_t=11, d_u=11  (NGCC-128)
    NAIBI_LEVEL == 5 -> NAIBI-V    k=2, n=1024, q=40961, eta=1, d_t=12, d_u=12  (NGCC-256)
    NAIBI_LEVEL == 7 -> NAIBI-VII k=2, n=2048, q=40961, eta=1, d_t=13, d_u=13  (NGCC-512)
Common: alpha=3, eta=1, shared secret = 32 bytes.

Byte layouts (canonical, matching the spec ordering and the pure-Python
reference oracle naibi_py/naibi.py under the SM3 backend):
    pk = seed_A(32) || Compress(t,d_t)                  (k*k polys, d_t bits/coef)
    sk = pack(s)    || pk || H(pk)(32) || z(32)         (FO!perp secret key)
    ct = Compress(u,d_u) || c(32) || pack(h)            (h is k*k*n bits)

This reference uses an exact negacyclic NTT (ntt_inline.h, portable C99) for
R_q multiplication; it is numerically identical to schoolbook and trivially
supports k=2 and k=3.  All hashing/XOF goes through sm3hash / pseudoXOF and
all randomness through drng_algorithm.
*/

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"
#include "auxfunc.h"
#include "ntt_inline.h"   /* negacyclic 16-bit Montgomery NTT for mat_mul */

extern DRNG_ctx drng_algorithm;

#ifndef NAIBI_LEVEL
#define NAIBI_LEVEL 1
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
#define MSG_LEN   64            /* NGCC-512: 512-bit message space M = {0,1}^512 */
#define SS_LEN    64
#define SEED_LEN  32
#define COINS_LEN 32
#define Z_LEN     64            /* NGCC-512: 512-bit implicit-rejection secret  */
#define KBAR_LEN  64            /* NGCC-512: 512-bit FO seed (Kbar / z) into KDF */

/* Public key: seed_A(32) || bar_t (k*k polynomials at d_t bits/coef). */
#define T_BITS_PER_POLY  (N * D_T)
#define T_BYTES          (K * K * T_BITS_PER_POLY / 8)
#define PK_BYTES         (SEED_LEN + T_BYTES)

/* Ciphertext u part: bar_u = Compress(u, d_u), k*k polys at d_u bits/coef. */
#define U_BITS_PER_POLY  (N * D_U)
#define U_BYTES          (K * K * U_BITS_PER_POLY / 8)

/* Hint and raw-key bit strings: one bit per coefficient of r in R_q^{k x k}. */
#define HINT_BYTES       (K * K * N / 8)

/* Total ciphertext: Compress(u,d_u) || c(32) || pack(h). */
#define CT_BYTES         (U_BYTES + MSG_LEN + HINT_BYTES)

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

/* Polynomial multiplication in R_q is performed inside mat_mul via the
 * negacyclic NTT (ntt_inline.h), numerically identical to schoolbook. */

/* ---- M_k(R_q) and A_alpha helpers -------------------------------------- */
typedef struct { poly_t e[K][K]; } mat_t;
typedef struct { poly_t u[K];   } algebra_t;

/* rho(u) for u = sum_i u_i y^i, the alpha-circulant regular representation:
 *   rho(u)_{r,c} = u_{r-c}            if r >= c
 *                = alpha * u_{k+r-c}  if r <  c.                       (eq:rho) */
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

/* Single-bit (LSB-first) string pack/unpack for the k^2 n hint and key bits. */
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
	/* block size mirrors the Python oracle: max(2048, n*bpc*4) bytes. */
	const size_t bpc   = 2;
	size_t block       = (size_t)N * bpc * 4;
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

/* NTT-accelerated k x k R_q-matrix multiplication: R = A * B. */
static void mat_mul(mat_t *R, const mat_t *A, const mat_t *B)
{
	int32_t At[K][K][N], Bt[K][K][N];
	for (int i = 0; i < K; i++)
		for (int j = 0; j < K; j++) {
			for (int l = 0; l < N; l++) At[i][j][l] = A->e[i][j].c[l];
			ntt_inplace(At[i][j]);
			for (int l = 0; l < N; l++) Bt[i][j][l] = B->e[i][j].c[l];
			ntt_inplace(Bt[i][j]);
		}
	for (int i = 0; i < K; i++)
		for (int j = 0; j < K; j++) {
			int32_t acc[N];
			for (int l = 0; l < N; l++) {
				int32_t s = ntt_mul(At[i][0][l], Bt[0][j][l]);
				for (int m = 1; m < K; m++)
					s = ntt_add(s, ntt_mul(At[i][m][l], Bt[m][j][l]));
				acc[l] = s;
			}
			invntt_inplace(acc);
			for (int l = 0; l < N; l++) R->e[i][j].c[l] = acc[l];
		}
}

static void mat_add(mat_t *R, const mat_t *A, const mat_t *B)
{
	for (int i = 0; i < K; i++)
		for (int j = 0; j < K; j++)
			poly_add(&R->e[i][j], &A->e[i][j], &B->e[i][j]);
}

/* Sample a generic K x K error matrix E in R_q^{K x K} from CBD (e <- chi^{KxK}),
 * row-major, using k^2 consecutive nonces starting at nonce0
 * (E[i][j] uses nonce0 + i*k + j). */
static void sample_error_mat(mat_t *E, const unsigned char seed[32],
                             unsigned char nonce0)
{
	for (int i = 0; i < K; i++)
		for (int j = 0; j < K; j++)
			sample_cbd_poly(&E->e[i][j], seed,
			    (unsigned char)(nonce0 + i * K + j));
}

/* Sample the structured secret s = (s_0,...,s_{k-1}) in A_alpha from CBD,
 * using k consecutive nonces starting at nonce0. */
static void sample_secret(algebra_t *s, const unsigned char seed[32],
                          unsigned char nonce0)
{
	for (int i = 0; i < K; i++)
		sample_cbd_poly(&s->u[i], seed, (unsigned char)(nonce0 + i));
}

/* Sample the K x K x N doubling bits ebar in {-1,0,1} (Definition 4):
 * 2 bits per coefficient (LSB-first), ebar = b1 - b0 in {-1,0,1}, drawn from
 * XOF(seed||nonce).  (b0,b1): (0,0)->0,(0,1)->1,(1,0)->-1,(1,1)->0 (Pr[0]=1/2). */
#define EBAR_BYTES (((2 * K * K * N) + 7) / 8)

static void sample_ebar(int8_t ebar[K][K][N], const unsigned char seed[32],
                        unsigned char nonce)
{
	unsigned char in[33];
	unsigned char buf[EBAR_BYTES];
	memcpy(in, seed, 32);
	in[32] = nonce;
	XOF(in, 33, buf, EBAR_BYTES);

	size_t idx = 0;
	for (int i = 0; i < K; i++)
		for (int j = 0; j < K; j++)
			for (int c = 0; c < N; c++) {
				size_t p0 = 2 * idx, p1 = 2 * idx + 1;
				int b0 = (buf[p0 >> 3] >> (p0 & 7)) & 1;
				int b1 = (buf[p1 >> 3] >> (p1 & 7)) & 1;
				ebar[i][j][c] = (int8_t)(b1 - b0);
				idx++;
			}
}

/* Coin expansion inside the FO-PKE (Remark 5, Section "Underlying PKE"):
 *   (s', e', e'', ebar) <- XOF(r), all deterministic in r, via nonces
 *     0          .. k-1       -> s'    (ephemeral secret in A_alpha)
 *     k          .. k+k^2-1   -> e'    (ephemeral error matrix)
 *     k+k^2      .. k+2k^2-1   -> e''  (fresh reconciliation error)
 *     k+2k^2                  -> ebar  (randomized-doubling bits) */
static void expand_coins(algebra_t *s_prime, mat_t *E_prime, mat_t *E_pp,
                         int8_t ebar[K][K][N],
                         const unsigned char coins[COINS_LEN])
{
	sample_secret(s_prime, coins, 0);
	sample_error_mat(E_prime, coins, (unsigned char)K);
	sample_error_mat(E_pp,    coins, (unsigned char)(K + K * K));
	sample_ebar(ebar, coins, (unsigned char)(K + 2 * K * K));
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

/* ---- Pack / unpack a compressed k*k matrix (row-major i,j, coef order) -- */
static void pack_mat_d(unsigned char *out, size_t out_len,
                       const mat_t *T, int d)
{
	memset(out, 0, out_len);
	size_t coef = 0;
	for (int i = 0; i < K; i++)
		for (int j = 0; j < K; j++)
			for (int c = 0; c < N; c++)
				dbits_write(out, coef++, compress_coef(T->e[i][j].c[c], d), d);
}

static void unpack_mat_d(mat_t *T, const unsigned char *in, int d)
{
	size_t coef = 0;
	for (int i = 0; i < K; i++)
		for (int j = 0; j < K; j++)
			for (int c = 0; c < N; c++)
				T->e[i][j].c[c] = decompress_coef(dbits_read(in, coef++, d), d);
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
 * wbar, ties toward 0.  Shift wbar so that c=0 arcs become canonical, then the
 * key bit is 1 exactly on the open interval (3q/4, 7q/4).  (Matches the Python
 * reference rec().) */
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

/* PExt(R; ebar) -> (h, k): per coefficient v of R, vbar = (2v - ebar) mod 2q,
 * emit hint bit h = c(vbar) and raw key bit k = b(vbar).  Bits are stored
 * LSB-first in row-major (i,j,coef) order across the k*k*n coefficients. */
static void pext(unsigned char hint[HINT_BYTES],
                 unsigned char key_bits[HINT_BYTES],
                 const mat_t *R, const int8_t ebar[K][K][N])
{
	int32_t twoq = 2 * (int32_t)Q;
	size_t idx = 0;
	memset(hint, 0, HINT_BYTES);
	memset(key_bits, 0, HINT_BYTES);
	for (int i = 0; i < K; i++)
		for (int j = 0; j < K; j++)
			for (int c = 0; c < N; c++) {
				int32_t v = R->e[i][j].c[c];     /* in [0,q) */
				int32_t vbar = (2 * v - (int32_t)ebar[i][j][c]) % twoq;
				if (vbar < 0) vbar += twoq;
				bit_set(hint,     idx, c_val(vbar));
				bit_set(key_bits, idx, b_val(vbar));
				idx++;
			}
}

/* PRec(R, h) -> k': per coefficient w of R with hint bit h, emit rec(2w, h). */
static void prec(unsigned char key_bits[HINT_BYTES],
                 const unsigned char hint[HINT_BYTES], const mat_t *R)
{
	int32_t twoq = 2 * (int32_t)Q;
	size_t idx = 0;
	memset(key_bits, 0, HINT_BYTES);
	for (int i = 0; i < K; i++)
		for (int j = 0; j < K; j++)
			for (int c = 0; c < N; c++) {
				int32_t w = R->e[i][j].c[c];     /* in [0,q) */
				int32_t wbar = (2 * w) % twoq;
				bit_set(key_bits, idx, rec_bit(wbar, bit_get(hint, idx)));
				idx++;
			}
}

/* ====================================================================
 * NAIBI-PKE-OTP (CPA-secure underlying PKE)
 * ==================================================================== */

/* KeyGen: seed_A (caller-supplied, random 32 bytes) defines A = XOF(seed_A);
 * s <- chi^k in A_alpha, e <- chi^{k x k}; t = A rho(s) + e; pk = seed_A ||
 * Compress(t,d_t).  s_seed/e_seed are 32-byte seeds drawn by the caller from
 * the DRNG so that sampling is fully reproducible. */
static void pke_core_keygen(unsigned char pk[PK_BYTES],
                            unsigned char s_packed[S_BYTES],
                            const unsigned char seedA[SEED_LEN],
                            const unsigned char s_seed[32],
                            const unsigned char e_seed[32])
{
	mat_t A;
	expand_a(&A, seedA);

	algebra_t s;
	sample_secret(&s, s_seed, 0);

	mat_t Rs, E, T;
	rho_to_mat(&Rs, &s);
	sample_error_mat(&E, e_seed, 0);
	mat_mul(&T, &A, &Rs);
	mat_add(&T, &T, &E);

	memcpy(pk, seedA, SEED_LEN);
	pack_mat_d(pk + SEED_LEN, T_BYTES, &T, D_T);

	pack_s_alg(s_packed, &s);
}

/* Enc(pk, m; coins): deterministic encryption with coins -> (s',e',e'',ebar).
 *   u = A rho(s') + e';
 *   (h,k) = PExt(t' rho(s') + e''; ebar);  K = Hash(k);  c = m XOR K;
 *   ct = Compress(u,d_u) || c || pack(h). */
static void pke_core_enc(unsigned char ct[CT_BYTES],
                         const unsigned char pk[PK_BYTES],
                         const unsigned char m[MSG_LEN],
                         const unsigned char coins[COINS_LEN])
{
	mat_t A, T_prime;
	expand_a(&A, pk);
	unpack_mat_d(&T_prime, pk + SEED_LEN, D_T);

	algebra_t s_prime;
	mat_t E_prime, E_pp;
	int8_t ebar[K][K][N];
	expand_coins(&s_prime, &E_prime, &E_pp, ebar, coins);

	mat_t Rs_prime;
	rho_to_mat(&Rs_prime, &s_prime);

	/* u = A rho(s') + e'. */
	mat_t U;
	mat_mul(&U, &A, &Rs_prime);
	mat_add(&U, &U, &E_prime);

	/* r = t' rho(s') + e''  (fresh reconciliation error, Remark 5). */
	mat_t R_enc;
	mat_mul(&R_enc, &T_prime, &Rs_prime);
	mat_add(&R_enc, &R_enc, &E_pp);

	unsigned char hint[HINT_BYTES];
	unsigned char key_bits[HINT_BYTES];
	pext(hint, key_bits, &R_enc, (const int8_t (*)[K][N])ebar);

	unsigned char K_otp[MSG_LEN];
	XOF(key_bits, HINT_BYTES, K_otp, MSG_LEN);

	pack_mat_d(ct, U_BYTES, &U, D_U);
	for (int i = 0; i < MSG_LEN; i++)
		ct[U_BYTES + i] = m[i] ^ K_otp[i];
	memcpy(ct + U_BYTES + MSG_LEN, hint, HINT_BYTES);
}

/* Dec(sk=s, ct): u' = Decompress(bar_u,d_u); k' = PRec(u' rho(s), h);
 * K' = Hash(k'); m' = c XOR K'. */
static void pke_core_dec(unsigned char m[MSG_LEN],
                         const unsigned char s_packed[S_BYTES],
                         const unsigned char ct[CT_BYTES])
{
	mat_t U_prime;
	unpack_mat_d(&U_prime, ct, D_U);

	algebra_t s;
	unpack_s_alg(&s, s_packed);
	mat_t Rs;
	rho_to_mat(&Rs, &s);

	mat_t R_dec;
	mat_mul(&R_dec, &U_prime, &Rs);

	const unsigned char *c    = ct + U_BYTES;
	const unsigned char *hint = ct + U_BYTES + MSG_LEN;

	unsigned char key_bits[HINT_BYTES];
	prec(key_bits, hint, &R_dec);

	unsigned char K_otp[MSG_LEN];
	XOF(key_bits, HINT_BYTES, K_otp, MSG_LEN);

	for (int i = 0; i < MSG_LEN; i++)
		m[i] = c[i] ^ K_otp[i];
}

/* ====================================================================
 * NAIBI-KEM (FO!perp with implicit rejection)
 * ==================================================================== */

/* G: {0,1}* -> {0,1}^{8*(KBAR_LEN+COINS_LEN)}, split into (Kbar, r)
 * (XOF/SHAKE placeholder; at NGCC-512 KBAR_LEN=64 so the seed half is 512-bit). */
static void G64(unsigned char Kbar[KBAR_LEN], unsigned char coins[COINS_LEN],
                const unsigned char *in, unsigned long long inlen)
{
	unsigned char out[KBAR_LEN + COINS_LEN];
	XOF(in, inlen, out, KBAR_LEN + COINS_LEN);
	memcpy(Kbar,  out,             KBAR_LEN);
	memcpy(coins, out + KBAR_LEN,  COINS_LEN);
}

/* KDF over (sel || H(ct)) -> 64-byte shared secret (SHAKE-256 placeholder).
 * The Python reference prefixes the KDF input with the tag "NAIBI-KDF"; we
 * match that here so the byte layout agrees with the oracle. */
static void final_kdf(unsigned char ss[SS_LEN],
                      const unsigned char sel[KBAR_LEN],
                      const unsigned char h_ct[32])
{
	static const unsigned char tag[] = "NAIBI-KDF";
	unsigned char buf[(sizeof(tag) - 1) + KBAR_LEN + 32];
	size_t off = 0;
	memcpy(buf + off, tag, sizeof(tag) - 1); off += sizeof(tag) - 1;
	memcpy(buf + off, sel, KBAR_LEN);        off += KBAR_LEN;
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

/* KeyGen (Algorithm "NAIBI-KEM.KeyGen"): draws seed_A, the secret/error seeds
 * and z from the DRNG; sk = pack(s) || pk || H(pk) || z. */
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

/* Encaps (Algorithm "NAIBI-KEM.Encaps"). */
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

/* Decaps (Algorithm "NAIBI-KEM.Decaps", implicit rejection). */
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
 * NAIBI-PKE-OTP public interface (the CPA-secure PKE the KEM is built on)
 *
 * Same pke_core_* primitives; the PKE secret key is just the packed ternary
 * secret s (no FO wrapping), and pke_encrypt takes a caller-supplied 32-byte
 * message.  pk / ct formats are identical to the KEM's.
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
