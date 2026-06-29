/*
NAIBI-KEX Optimized Implementation (AVX2).

NAIBI-KEX-ES (NI-DH-ES) is a non-interactive ephemeral-static key exchange
built directly on the reconciliation layer of NAIBI (the full k×k matrix
variant), implementing Algorithm 4 of the specification.
No FO transform, no XOR mask, no MAC confirmation pass.

      Initiator A (ephemeral)              Responder B (static long-term)
      -----------------------              ------------------------------
                                    (pkB, skB) <- KeyGen()
      coins <- random(32)
      (s',E',E'',ebar) <- expand_coins(coins)
      ū_A = Compress(A*ρ(s')+E', d_u)
      h_A, k_A = PExt(T'_B*ρ(s')+E''; ebar)
      K_A = KDF(k_A || ū_A || pkB)
      m1 = (ū_A, h_A)  ------- m1 ------->
                                    U'_A = Decompress(ū_A, d_u)
                                    k_B  = PRec(U'_A*ρ(s_B), h_A)
                                    K_B  = KDF(k_B || ū_A || pkB)

Both parties hold the same SS_LEN-byte shared secret K_A == K_B.
B is implicitly authenticated; A is anonymous.
Inner multiplications use the AVX2-accelerated negacyclic NTT (ntt_avx2.h).

Parameter sets (selected by NAIBI_LEVEL in KEX_AlgorithmInstance.h):
    NAIBI_LEVEL == 1 -> NAIBI-KEX-ES-I    k=2, n=512,  q=19457  (NGCC-128)
    NAIBI_LEVEL == 5 -> NAIBI-KEX-ES-V    k=2, n=1024, q=40961  (NGCC-256)
    NAIBI_LEVEL == 7 -> NAIBI-KEX-ES-VII  k=2, n=2048, q=40961  (NGCC-512)

All hashing/XOF goes through sm3hash / pseudoXOF (auxfunc) and all randomness
through drng_algorithm, exactly as in the KEM reference.
*/

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "KEX_AlgorithmInstance.h"
#include "drng.h"
#include "auxfunc.h"
#include "ntt_avx2.h"   /* negacyclic 16-bit Montgomery NTT for mat_mul */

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
#define SS_LEN    64
#define SEED_LEN  32
#define COINS_LEN 32
#define Z_LEN     64            /* NGCC-512: 512-bit reject secret */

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


/* NI-DH-ES message: ū_A (U_BYTES) || h_A (HINT_BYTES).  No XOR mask. */
#define ES_MSG_BYTES (U_BYTES + HINT_BYTES)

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
	const size_t total   = tag_len + HINT_BYTES + U_BYTES + PK_BYTES;
	unsigned char *buf   = (unsigned char *)malloc(total);
	size_t off = 0;
	memcpy(buf + off, tag,      tag_len);  off += tag_len;
	memcpy(buf + off, key_bits, HINT_BYTES); off += HINT_BYTES;
	memcpy(buf + off, u_bar,    U_BYTES);    off += U_BYTES;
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
 *      (s',E',E'',ebar) <- expand_coins(coins)
 *      ū_A  = Compress(A*ρ(s')+E', d_u)
 *      h_A, k_A = PExt(T'_B*ρ(s')+E''; ebar)
 *      K_A = KDF(k_A || ū_A || pkB)
 *      m1 = (ū_A, h_A)  --- m1 --->
 *                                    U'_A = Decompress(ū_A, d_u)
 *                                    k_B  = PRec(U'_A*ρ(s_B), h_A)
 *                                    K_B  = KDF(k_B || ū_A || pkB)
 *
 * B is implicitly authenticated; A is anonymous.
 *
 * Buffer sizes:
 *     kex_get_pk_len_bytes()  = PK_BYTES    (B's long-term public key)
 *     kex_get_sk_len_bytes()  = SK_BYTES    (B's long-term secret key)
 *     kex_get_sta_len_bytes() = SS_LEN      (A stores K_A)
 *     kex_get_stb_len_bytes() = 0           (B has no intermediate state)
 *     kex_get_total_msg_len_bytes() = ES_MSG_BYTES = U_BYTES + HINT_BYTES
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

/* Pass 1 (Algorithm 4, Alice): sample ephemeral keys; compute ū_A and h_A;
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

	mat_t A, T_prime;
	expand_a(&A, pkb);
	unpack_mat_d(&T_prime, pkb + SEED_LEN, D_T);  /* T'_B = Decompress(T̂_B, d_t) */

	algebra_t s_prime;
	mat_t E_prime, E_pp;
	int8_t ebar[K][K][N];
	expand_coins(&s_prime, &E_prime, &E_pp, ebar, coins);

	mat_t Rs_prime;
	rho_to_mat(&Rs_prime, &s_prime);

	/* ū_A = Compress(A*ρ(s')+E', d_u) */
	mat_t U;
	mat_mul(&U, &A, &Rs_prime);
	mat_add(&U, &U, &E_prime);
	unsigned char *u_bar = m1;
	pack_mat_d(u_bar, U_BYTES, &U, D_U);

	/* R_A = T'_B*ρ(s')+E'' (hint on the ephemeral secret) */
	mat_t R_A;
	mat_mul(&R_A, &T_prime, &Rs_prime);
	mat_add(&R_A, &R_A, &E_pp);

	/* (h_A, k_A) = PExt(R_A; ebar) */
	unsigned char key_bits[HINT_BYTES];
	unsigned char *h_A = m1 + U_BYTES;
	pext(h_A, key_bits, &R_A, (const int8_t (*)[K][N])ebar);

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

/* Bob (Algorithm 4): parse m1=(ū_A,h_A); compute R_B = Decomp(ū_A)*ρ(s_B);
 * k_B = PRec(R_B, h_A); K_B = KDF(k_B || ū_A || pkb). */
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
	const unsigned char *h_A      = ma + U_BYTES;

	/* U'_A = Decompress(ū_A, d_u) */
	mat_t U_prime;
	unpack_mat_d(&U_prime, u_bar, D_U);

	/* R_B = U'_A*ρ(s_B) */
	algebra_t s;
	unpack_s_alg(&s, s_packed);
	mat_t Rs;
	rho_to_mat(&Rs, &s);
	mat_t R_B;
	mat_mul(&R_B, &U_prime, &Rs);

	/* k_B = PRec(R_B, h_A) */
	unsigned char key_bits[HINT_BYTES];
	prec(key_bits, h_A, &R_B);

	/* K_B = KDF(k_B || ū_A || pkb) */
	es_kdf(ssb, key_bits, u_bar, pkb);
	*ssb_len_bytes = SS_LEN;
	return 0;
}
