/*
 * ntt_avx2.h — AVX2-accelerated 16-bit Montgomery negacyclic NTT
 *
 * Drop-in replacement for ntt_inline.h (same public API, numerically identical).
 *
 * Two code paths selected at compile time by NTT_Q:
 *
 *   q = 19457 (Level 1, NAIBI-I / NAIBI-compact-I):
 *     q < 32768, so a+t stays within int16_t (-29184..29184 < 32767).
 *     16-wide butterfly using _mm256_*_epi16 — full 16× parallelism.
 *
 *   q = 40961 (Levels 5 and 7, NAIBI-V/512):
 *     q > 32767, so a+t overflows int16_t (reaches ±61441).
 *     8-wide butterfly using _mm256_*_epi32 — load/store int16, compute int32.
 *     Montgomery multiply uses mullo_epi32 on sign-extended values.
 *
 * Levels below L=8 always use scalar fallback (same as ntt_inline.h).
 *
 * Requires: -mavx2; NAIBI_LEVEL must be defined before inclusion.
 */

#ifndef NAIBI_NTT_AVX2_H
#define NAIBI_NTT_AVX2_H

#include <stdint.h>
#include <string.h>
#include <immintrin.h>

#ifndef NAIBI_LEVEL
#  error "NAIBI_LEVEL must be defined (1, 5, or 7)"
#endif

/* ── Parameters (identical to ntt_inline.h) ─────────────────────────────── */
#if NAIBI_LEVEL == 1
#  define NTT_N        512
#  define NTT_Q        19457
#  define NTT_PSI      5
#  define NTT_LOG_N    9
#  define NTT_QINV_16  (-19455)
#  define NTT_R2_Q_16  9659
#  define NTT_N_INV_16 (-38)
#elif NAIBI_LEVEL == 5
#  define NTT_N        1024
#  define NTT_Q        40961
#  define NTT_PSI      32
#  define NTT_LOG_N    10
#  define NTT_QINV_16  24577
#  define NTT_R2_Q_16  1641
#  define NTT_N_INV_16 (-40)
#elif NAIBI_LEVEL == 7
#  define NTT_N        2048
#  define NTT_Q        40961
#  define NTT_PSI      28
#  define NTT_LOG_N    11
#  define NTT_QINV_16  24577
#  define NTT_R2_Q_16  1641
#  define NTT_N_INV_16 (-20)
#else
#  error "NAIBI_LEVEL must be 1, 5, or 7"
#endif

/* q fits in signed int16 iff q <= 32767 */
#if NTT_Q <= 32767
#  define NTT_USE_I16_BUTTERFLY 1
#else
#  define NTT_USE_I16_BUTTERFLY 0
#endif

/* ── Scalar utilities (unchanged from ntt_inline.h) ─────────────────────── */
static inline int32_t mont_reduce_16(int32_t a)
{
    int16_t m = (int16_t)((int16_t)a * NTT_QINV_16);
    int64_t t = (int64_t)a - (int64_t)m * (int64_t)NTT_Q;  /* 64-bit: q=40961>2^15 */
    return (int32_t)(t >> 16);
}
static inline int32_t to_mont_16(int32_t a)
{
    return mont_reduce_16(a * NTT_R2_Q_16);
}
static inline int32_t ntt_mul(int32_t a, int32_t b)
{
    int32_t r = mont_reduce_16((int32_t)(int16_t)a * (int16_t)b);
    if (r >  NTT_Q/2) r -= NTT_Q;
    if (r < -NTT_Q/2) r += NTT_Q;
    return r;
}
static inline int32_t ntt_add(int32_t a, int32_t b)
{
    int32_t s = a + b;
    if (s >  NTT_Q/2) s -= NTT_Q;
    if (s < -NTT_Q/2) s += NTT_Q;
    return s;
}

/* ── Pre-computed zeta tables for NAIBI_LEVEL == 1 ──────────────────── */
static const int16_t _ntt_zetas_m16[NTT_N] = {
      7165,   1204,  -9253,  -3969,    225,   5917,   5480,  -3329,
      3840,   8887,   2726,  -8821,  -3559,   6199,  -1503,    945,
     -8865,   8137,  -1885,  -1145,   2668,   4614,   7042,  -9554,
      7917,   4809,   8630,   1681,  -6228,  -6570,   7861,  -4360,
     -2954,  -2104,  -4063,   1506,   3356,  -7819,   4774,  -1487,
      1499,   5349,   1054,  -4624,   7189,   2354,   5600,   2421,
      7864,    648,   2583,  -7566,  -7248,   2926,   8961,  -3537,
      4717,    646,  -6613,   5789,  -6505,  -8493,   -615,   4581,
      3015,  -6323,  -4396,  -9586,   4426,   1295,    568,   1274,
      6789,   9130,  -8466,  -6794,  -6277,   2432,  -5439,   6915,
      4620,   7348,   8752,   4284,  -5802,   4114,   3968,   2049,
      6047,   9247,   4161,    -53,  -1100,   -823,  -9496,  -1020,
      2165,   8076,   9492,   7314,  -3856,  -3168,   6829,   4561,
      2939,  -3479,  -2788,   9093,  -1442,  -7482,  -2260,  -4521,
     -7621,  -3597,   -556,   -699,   3481,   -208,  -2991,   7473,
     -9339,  -4847,  -8241,   -877,    888,   3636,   4765,   2946,
      4012,  -8814,   2159,  -1940,   5625,  -7731,    801,  -5397,
     -1285,   8148,  -9678,  -6498,   8310,   -681,   1339,   4168,
     -7598,   8855,  -8211,  -9168,   8329,  -1392,    937,  -5366,
      3355,   3483,   1723,   3111,    -44,  -8594,   1955,   7742,
      3978,   5771,  -4290,  -1264,   6072,   -905,   2608,   1739,
     -1439,  -2474,   6893,   1142,   4612,    479,   3801,   2154,
      2030,  -3257,   6204,   5420,  -6087,  -4678,  -9459,   8860,
      1183,  -3307,  -9669,   8526,  -6969,   1702,   4082,  -2217,
     -2453,  -2419,   6842,  -6166,  -6092,  -6539,  -5257,  -7064,
     -5388,  -5234,   2377,   5263,  -1269,   2429,    224,  -2238,
     -1242,   8587,   4773,  -9642,  -8851,   5565,   1915,  -7146,
     -4481,  -2309,   6740,  -1325,  -8043,  -1118,  -3916,  -6043,
     -4246,   7330,   3816,   7737,    885,  -1372,  -4388,  -2717,
     -4353,  -9147,   8128,  -6159,   2864,   7520,   1871,   3717,
      4045,   7360,   5557,   1982,   9197,  -5200,   3053,  -7745,
         9,  -4433,   8002,  -2468,   2743,  -6385,   2383,  -4178,
     -3089,   6020,  -7351,   -388,   1125,  -9329,   7943,   2812,
      -257,   5521,  -5827,  -5191,   1662,  -7919,  -7515,   4725,
     -5411,   1771,  -9425,  -5725,  -6117,   3613,  -3704,  -8856,
       671,   4588,   4236,   8405,   7774,   6064,    391,  -2343,
      4687,   8937,   -858,   7530,  -2677,   -181,   4413,  -7435,
      7495,   7288,   5270,  -3663,  -2969,  -7687,   8543,  -7352,
       406,   3240,  -6542,   1084,   2674,  -4827,   5891,   1772,
      4128,   3230,   5849,   9488,   6389,  -3551,  -3075,   3448,
     -4382,   7299,  -2523,  -9016,   2673,   6475,   2840,   6370,
     -4969,   6736,  -3416,   4944,   7529,  -7297,  -7738,  -4339,
      3643,  -2174,   4846,   1963,  -9553,   1113,    383,  -9212,
     -8679,   7321,   1348,   -265,  -5500,  -4115,  -8566,  -5100,
     -8632,   1466,   8546,  -2344,    177,   3617,  -4769,   3348,
     -4762,   2062,   5517,   6551,  -7210,   1504,   8157,  -3148,
       809,   1472,  -2780,  -3495,  -2052,  -1040,   4502,  -1549,
     -7781,  -4778,  -2291,  -4385,   4440,  -1277,   4368,  -4727,
       603,  -5156,  -8662,  -9700,   8668,    259,   4005,  -7528,
     -6425,   1826,  -9476,   6424,   2636,  -3405,   6695,   1383,
       924,   5361,  -2141,  -6926,   2731,  -6960,   4685,  -7373,
     -2682,  -2042,   8615,  -3902,   -220,  -4056,  -9682,   -204,
       433,   9398,  -1993,  -6320,  -8554,  -4525,  -6417,   8695,
     -7195,   7087,  -4449,   5710,   3603,   2395,   -452,  -8687,
     -9307,   3172,  -7894,   7643,   8479,  -3933,  -8381,   5386,
      5915,   2922,  -9431,   3716,   4069,   8510,    953,   8372,
      7192,   7362,  -4704,   8084,   8454,   6219,  -6828,   3594,
     -7483,  -6713,  -7572,   6858,  -6345,  -7312,   1120,   8267,
     -6210,   4021,   4408,  -9296,  -5341,   8368,   9575,   3184,
     -2948,   7912,  -5214,  -6625,  -1301,  -5590,   -123,   8699,
     -1773,  -2264,   -377,   -229,   4425,  -6860,  -2483,   5872,
     -2308,  -6821,   1726,   8119,  -5137,  -1314,   9355,   -872,
       768,  -2114,   8328,  -9547,   7071,  -6543,  -4192,    189,
        45,  -2708,   1096,   7117,  -5742,   6989,  -7542,  -1433
};
static const int16_t _ntt_zetas_inv_m16[NTT_N] = {
      7165,  -1204,   3969,   9253,   3329,  -5480,  -5917,   -225,
      -945,   1503,  -6199,   3559,   8821,  -2726,  -8887,  -3840,
      4360,  -7861,   6570,   6228,  -1681,  -8630,  -4809,  -7917,
      9554,  -7042,  -4614,  -2668,   1145,   1885,  -8137,   8865,
     -4581,    615,   8493,   6505,  -5789,   6613,   -646,  -4717,
      3537,  -8961,  -2926,   7248,   7566,  -2583,   -648,  -7864,
     -2421,  -5600,  -2354,  -7189,   4624,  -1054,  -5349,  -1499,
      1487,  -4774,   7819,  -3356,  -1506,   4063,   2104,   2954,
     -2946,  -4765,  -3636,   -888,    877,   8241,   4847,   9339,
     -7473,   2991,    208,  -3481,    699,    556,   3597,   7621,
      4521,   2260,   7482,   1442,  -9093,   2788,   3479,  -2939,
     -4561,  -6829,   3168,   3856,  -7314,  -9492,  -8076,  -2165,
      1020,   9496,    823,   1100,     53,  -4161,  -9247,  -6047,
     -2049,  -3968,  -4114,   5802,  -4284,  -8752,  -7348,  -4620,
     -6915,   5439,  -2432,   6277,   6794,   8466,  -9130,  -6789,
     -1274,   -568,  -1295,  -4426,   9586,   4396,   6323,  -3015,
      4178,  -2383,   6385,  -2743,   2468,  -8002,   4433,     -9,
      7745,  -3053,   5200,  -9197,  -1982,  -5557,  -7360,  -4045,
     -3717,  -1871,  -7520,  -2864,   6159,  -8128,   9147,   4353,
      2717,   4388,   1372,   -885,  -7737,  -3816,  -7330,   4246,
      6043,   3916,   1118,   8043,   1325,  -6740,   2309,   4481,
      7146,  -1915,  -5565,   8851,   9642,  -4773,  -8587,   1242,
      2238,   -224,  -2429,   1269,  -5263,  -2377,   5234,   5388,
      7064,   5257,   6539,   6092,   6166,  -6842,   2419,   2453,
      2217,  -4082,  -1702,   6969,  -8526,   9669,   3307,  -1183,
     -8860,   9459,   4678,   6087,  -5420,  -6204,   3257,  -2030,
     -2154,  -3801,   -479,  -4612,  -1142,  -6893,   2474,   1439,
     -1739,  -2608,    905,  -6072,   1264,   4290,  -5771,  -3978,
     -7742,  -1955,   8594,     44,  -3111,  -1723,  -3483,  -3355,
      5366,   -937,   1392,  -8329,   9168,   8211,  -8855,   7598,
     -4168,  -1339,    681,  -8310,   6498,   9678,  -8148,   1285,
      5397,   -801,   7731,  -5625,   1940,  -2159,   8814,  -4012,
      1433,   7542,  -6989,   5742,  -7117,  -1096,   2708,    -45,
      -189,   4192,   6543,  -7071,   9547,  -8328,   2114,   -768,
       872,  -9355,   1314,   5137,  -8119,  -1726,   6821,   2308,
     -5872,   2483,   6860,  -4425,    229,    377,   2264,   1773,
     -8699,    123,   5590,   1301,   6625,   5214,  -7912,   2948,
     -3184,  -9575,  -8368,   5341,   9296,  -4408,  -4021,   6210,
     -8267,  -1120,   7312,   6345,  -6858,   7572,   6713,   7483,
     -3594,   6828,  -6219,  -8454,  -8084,   4704,  -7362,  -7192,
     -8372,   -953,  -8510,  -4069,  -3716,   9431,  -2922,  -5915,
     -5386,   8381,   3933,  -8479,  -7643,   7894,  -3172,   9307,
      8687,    452,  -2395,  -3603,  -5710,   4449,  -7087,   7195,
     -8695,   6417,   4525,   8554,   6320,   1993,  -9398,   -433,
       204,   9682,   4056,    220,   3902,  -8615,   2042,   2682,
      7373,  -4685,   6960,  -2731,   6926,   2141,  -5361,   -924,
     -1383,  -6695,   3405,  -2636,  -6424,   9476,  -1826,   6425,
      7528,  -4005,   -259,  -8668,   9700,   8662,   5156,   -603,
      4727,  -4368,   1277,  -4440,   4385,   2291,   4778,   7781,
      1549,  -4502,   1040,   2052,   3495,   2780,  -1472,   -809,
      3148,  -8157,  -1504,   7210,  -6551,  -5517,  -2062,   4762,
     -3348,   4769,  -3617,   -177,   2344,  -8546,  -1466,   8632,
      5100,   8566,   4115,   5500,    265,  -1348,  -7321,   8679,
      9212,   -383,  -1113,   9553,  -1963,  -4846,   2174,  -3643,
      4339,   7738,   7297,  -7529,  -4944,   3416,  -6736,   4969,
     -6370,  -2840,  -6475,  -2673,   9016,   2523,  -7299,   4382,
     -3448,   3075,   3551,  -6389,  -9488,  -5849,  -3230,  -4128,
     -1772,  -5891,   4827,  -2674,  -1084,   6542,  -3240,   -406,
      7352,  -8543,   7687,   2969,   3663,  -5270,  -7288,  -7495,
      7435,  -4413,    181,   2677,  -7530,    858,  -8937,  -4687,
      2343,   -391,  -6064,  -7774,  -8405,  -4236,  -4588,   -671,
      8856,   3704,  -3613,   6117,   5725,   9425,  -1771,   5411,
     -4725,   7515,   7919,  -1662,   5191,   5827,  -5521,    257,
     -2812,  -7943,   9329,  -1125,    388,   7351,  -6020,   3089
};

/* ══════════════════════════════════════════════════════════════════════════
 * PATH A: 16-bit butterfly — only safe when NTT_Q <= 32767
 *         (Level 1, q=19457: max |a+t| = 9728+19456 = 29184 < 32767 ✓)
 * ══════════════════════════════════════════════════════════════════════════ */
#if NTT_USE_I16_BUTTERFLY

/* Montgomery multiply: (a*b*R^{-1}) mod q, result in (-q,q), 16-bit lanes.
 * For q < 32768, q as int16_t is positive — no mulhi correction needed. */
static inline __m256i _mont_mul_i16(__m256i a, __m256i b,
                                    __m256i q16, __m256i qinv16)
{
    __m256i lo  = _mm256_mullo_epi16(a, b);
    __m256i hi  = _mm256_mulhi_epi16(a, b);
    __m256i u   = _mm256_mullo_epi16(lo, qinv16);
    __m256i uh  = _mm256_mulhi_epi16(u, q16);
    return _mm256_sub_epi16(hi, uh);
}

/* Center-reduce each lane into (-q/2, q/2] (one step, input in (-3q/2, 3q/2)). */
static inline __m256i _center_i16(__m256i a, __m256i q16,
                                  __m256i hq, __m256i nhq)
{
    __m256i m1 = _mm256_cmpgt_epi16(a, hq);
    a = _mm256_sub_epi16(a, _mm256_and_si256(m1, q16));
    __m256i m2 = _mm256_cmpgt_epi16(nhq, a);
    a = _mm256_add_epi16(a, _mm256_and_si256(m2, q16));
    return a;
}

/* Cooley-Tukey butterfly for one level, 16-wide. */
static void _ct_avx2_i16(int16_t *buf, int start, int L, int16_t zs)
{
    __m256i q16   = _mm256_set1_epi16((int16_t)NTT_Q);
    __m256i qi16  = _mm256_set1_epi16((int16_t)NTT_QINV_16);
    __m256i hq    = _mm256_set1_epi16((int16_t)(NTT_Q / 2));
    __m256i nhq   = _mm256_set1_epi16((int16_t)(-(NTT_Q / 2)));
    __m256i zeta  = _mm256_set1_epi16(zs);
    int j = start, end = start + L;

    for (; j + 16 <= end; j += 16) {
        __m256i a = _mm256_loadu_si256((const __m256i *)(buf + j));
        __m256i b = _mm256_loadu_si256((const __m256i *)(buf + j + L));
        __m256i t = _mont_mul_i16(b, zeta, q16, qi16);
        _mm256_storeu_si256((__m256i *)(buf + j),
            _center_i16(_mm256_add_epi16(a, t), q16, hq, nhq));
        _mm256_storeu_si256((__m256i *)(buf + j + L),
            _center_i16(_mm256_sub_epi16(a, t), q16, hq, nhq));
    }
    for (; j < end; j++) {
        int32_t t = mont_reduce_16((int32_t)zs * buf[j + L]);
        int32_t u = buf[j], un = u + t, vn = u - t;
        if (un >  NTT_Q/2) un -= NTT_Q;
        if (un < -NTT_Q/2) un += NTT_Q;
        if (vn >  NTT_Q/2) vn -= NTT_Q;
        if (vn < -NTT_Q/2) vn += NTT_Q;
        buf[j] = (int16_t)un; buf[j + L] = (int16_t)vn;
    }
}

/* Gentleman-Sande butterfly for one level, 16-wide. */
static void _gs_avx2_i16(int16_t *buf, int start, int L, int16_t zis)
{
    __m256i q16  = _mm256_set1_epi16((int16_t)NTT_Q);
    __m256i qi16 = _mm256_set1_epi16((int16_t)NTT_QINV_16);
    __m256i hq   = _mm256_set1_epi16((int16_t)(NTT_Q / 2));
    __m256i nhq  = _mm256_set1_epi16((int16_t)(-(NTT_Q / 2)));
    __m256i zinv = _mm256_set1_epi16(zis);
    int j = start, end = start + L;

    for (; j + 16 <= end; j += 16) {
        __m256i a = _mm256_loadu_si256((const __m256i *)(buf + j));
        __m256i b = _mm256_loadu_si256((const __m256i *)(buf + j + L));
        __m256i s = _center_i16(_mm256_add_epi16(a, b), q16, hq, nhq);
        __m256i d = _mont_mul_i16(_mm256_sub_epi16(a, b), zinv, q16, qi16);
        _mm256_storeu_si256((__m256i *)(buf + j),     s);
        _mm256_storeu_si256((__m256i *)(buf + j + L),
            _center_i16(d, q16, hq, nhq));
    }
    for (; j < end; j++) {
        int32_t t = buf[j], s = buf[j + L];
        int32_t un = t + s, vn = mont_reduce_16((int32_t)zis * (t - s));
        if (un >  NTT_Q/2) un -= NTT_Q;
        if (un < -NTT_Q/2) un += NTT_Q;
        if (vn >  NTT_Q/2) vn -= NTT_Q;
        if (vn < -NTT_Q/2) vn += NTT_Q;
        buf[j] = (int16_t)un; buf[j + L] = (int16_t)vn;
    }
}

#define _NTT_CT_LEVEL(buf, start, L, zs)  _ct_avx2_i16(buf, start, L, zs)
#define _NTT_GS_LEVEL(buf, start, L, zis) _gs_avx2_i16(buf, start, L, zis)
#define _NTT_AVX_THRESHOLD 16   /* process 16 elements at a time */

/* ══════════════════════════════════════════════════════════════════════════
 * PATH B: 32-bit butterfly — required when NTT_Q > 32767
 *         (Levels 5/7, q=40961: a+t can reach ±61441, needs int32)
 *
 * Strategy: load 16 int16_t, split into two groups of 8 int32_t,
 *           compute butterfly in 32-bit, pack back to int16_t.
 *
 * Mont multiply in 32-bit:
 *   prod = a * b (fits in int32 since |a|,|b| <= q/2 = 20480)
 *   u_raw = prod_lo16 * QINV mod 2^16 (unsigned)
 *   u = sign_extend_16(u_raw)    (signed 16-bit → int32, range (-32768,32767))
 *   t = (prod - u * q) >> 16     (fits in int32, result in (-q,q))
 * ══════════════════════════════════════════════════════════════════════════ */
#else /* !NTT_USE_I16_BUTTERFLY */

static inline __m256i _mont_mul_i32(__m256i a32, __m256i b32,
                                    __m256i q32, __m256i qi32)
{
    /* a32, b32 in (-q/2, q/2]: |product| <= (q/2)^2 <= 419M < 2^31 */
    __m256i prod     = _mm256_mullo_epi32(a32, b32);
    __m256i mask16   = _mm256_set1_epi32(0xFFFF);
    __m256i prod_lo  = _mm256_and_si256(prod, mask16);
    /* u_raw = prod_lo * QINV mod 2^16 (unsigned) */
    __m256i u_raw    = _mm256_and_si256(_mm256_mullo_epi32(prod_lo, qi32), mask16);
    /* sign-extend u_raw from 16-bit: subtract 65536 where >= 32768 */
    __m256i need_fix = _mm256_cmpgt_epi32(u_raw, _mm256_set1_epi32(32767));
    __m256i u        = _mm256_sub_epi32(u_raw,
                           _mm256_and_si256(need_fix, _mm256_set1_epi32(65536)));
    /* t = (prod - u * q) >> 16;  |u*q| <= 32767*40961 = 1.342B < 2^31 */
    __m256i t = _mm256_srai_epi32(_mm256_sub_epi32(prod,
                    _mm256_mullo_epi32(u, q32)), 16);
    return t;   /* result in (-q, q) */
}

static inline __m256i _center_i32(__m256i a,
                                  __m256i q32, __m256i hq32, __m256i nhq32)
{
    __m256i m1 = _mm256_cmpgt_epi32(a, hq32);
    a = _mm256_sub_epi32(a, _mm256_and_si256(m1, q32));
    __m256i m2 = _mm256_cmpgt_epi32(nhq32, a);
    a = _mm256_add_epi32(a, _mm256_and_si256(m2, q32));
    return a;
}

/*
 * Helper: pack two int32 AVX2 registers (8 int32 each → 16 int16) back to
 * sequential int16_t order.  _mm256_packs_epi32 interleaves within 128-bit
 * lanes, so we need one permute to restore linear order.
 */
static inline __m256i _pack_i32_to_i16(__m256i lo8, __m256i hi8)
{
    /* packs: [lo[0..3],hi[0..3], lo[4..7],hi[4..7]] */
    __m256i packed = _mm256_packs_epi32(lo8, hi8);
    /* permute 64-bit lanes [0,2,1,3] → linear order */
    return _mm256_permute4x64_epi64(packed, 0xD8);
}

/* Cooley-Tukey butterfly for one level, 8-wide int32 (processes 16 i16). */
static void _ct_avx2_i32(int16_t *buf, int start, int L, int16_t zs)
{
    __m256i q32   = _mm256_set1_epi32(NTT_Q);
    __m256i qi32  = _mm256_set1_epi32((int32_t)(uint16_t)NTT_QINV_16);
    __m256i hq32  = _mm256_set1_epi32(NTT_Q / 2);
    __m256i nhq32 = _mm256_set1_epi32(-(NTT_Q / 2));
    __m256i z32   = _mm256_set1_epi32((int32_t)zs);
    int j = start, end = start + L;

    for (; j + 16 <= end; j += 16) {
        __m256i a16 = _mm256_loadu_si256((const __m256i *)(buf + j));
        __m256i b16 = _mm256_loadu_si256((const __m256i *)(buf + j + L));
        /* Sign-extend lower/upper 8 int16 → int32 */
        __m256i a_lo = _mm256_cvtepi16_epi32(_mm256_castsi256_si128(a16));
        __m256i a_hi = _mm256_cvtepi16_epi32(_mm256_extracti128_si256(a16, 1));
        __m256i b_lo = _mm256_cvtepi16_epi32(_mm256_castsi256_si128(b16));
        __m256i b_hi = _mm256_cvtepi16_epi32(_mm256_extracti128_si256(b16, 1));
        /* t = mont(b, zeta) in (-q, q) */
        __m256i t_lo = _mont_mul_i32(b_lo, z32, q32, qi32);
        __m256i t_hi = _mont_mul_i32(b_hi, z32, q32, qi32);
        /* butterfly + center reduce */
        __m256i ap_lo = _center_i32(_mm256_add_epi32(a_lo, t_lo), q32, hq32, nhq32);
        __m256i bp_lo = _center_i32(_mm256_sub_epi32(a_lo, t_lo), q32, hq32, nhq32);
        __m256i ap_hi = _center_i32(_mm256_add_epi32(a_hi, t_hi), q32, hq32, nhq32);
        __m256i bp_hi = _center_i32(_mm256_sub_epi32(a_hi, t_hi), q32, hq32, nhq32);
        /* pack back to int16 (values in (-q/2,q/2] fit in int16 since q/2=20480<32767) */
        _mm256_storeu_si256((__m256i *)(buf + j),
            _pack_i32_to_i16(ap_lo, ap_hi));
        _mm256_storeu_si256((__m256i *)(buf + j + L),
            _pack_i32_to_i16(bp_lo, bp_hi));
    }
    for (; j < end; j++) {
        int32_t t = mont_reduce_16((int32_t)zs * buf[j + L]);
        int32_t u = buf[j], un = u + t, vn = u - t;
        if (un >  NTT_Q/2) un -= NTT_Q;
        if (un < -NTT_Q/2) un += NTT_Q;
        if (vn >  NTT_Q/2) vn -= NTT_Q;
        if (vn < -NTT_Q/2) vn += NTT_Q;
        buf[j] = (int16_t)un; buf[j + L] = (int16_t)vn;
    }
}

/* Gentleman-Sande butterfly for one level, 8-wide int32 (processes 16 i16). */
static void _gs_avx2_i32(int16_t *buf, int start, int L, int16_t zis)
{
    __m256i q32   = _mm256_set1_epi32(NTT_Q);
    __m256i qi32  = _mm256_set1_epi32((int32_t)(uint16_t)NTT_QINV_16);
    __m256i hq32  = _mm256_set1_epi32(NTT_Q / 2);
    __m256i nhq32 = _mm256_set1_epi32(-(NTT_Q / 2));
    __m256i z32   = _mm256_set1_epi32((int32_t)zis);
    int j = start, end = start + L;

    for (; j + 16 <= end; j += 16) {
        __m256i a16 = _mm256_loadu_si256((const __m256i *)(buf + j));
        __m256i b16 = _mm256_loadu_si256((const __m256i *)(buf + j + L));
        __m256i a_lo = _mm256_cvtepi16_epi32(_mm256_castsi256_si128(a16));
        __m256i a_hi = _mm256_cvtepi16_epi32(_mm256_extracti128_si256(a16, 1));
        __m256i b_lo = _mm256_cvtepi16_epi32(_mm256_castsi256_si128(b16));
        __m256i b_hi = _mm256_cvtepi16_epi32(_mm256_extracti128_si256(b16, 1));
        /* sum = center(a + b) */
        __m256i s_lo = _center_i32(_mm256_add_epi32(a_lo, b_lo), q32, hq32, nhq32);
        __m256i s_hi = _center_i32(_mm256_add_epi32(a_hi, b_hi), q32, hq32, nhq32);
        /* diff = mont(a - b, zinv) then center */
        __m256i d_lo = _center_i32(
            _mont_mul_i32(_center_i32(_mm256_sub_epi32(a_lo, b_lo), q32, hq32, nhq32), z32, q32, qi32),
            q32, hq32, nhq32);
        __m256i d_hi = _center_i32(
            _mont_mul_i32(_center_i32(_mm256_sub_epi32(a_hi, b_hi), q32, hq32, nhq32), z32, q32, qi32),
            q32, hq32, nhq32);
        _mm256_storeu_si256((__m256i *)(buf + j),
            _pack_i32_to_i16(s_lo, s_hi));
        _mm256_storeu_si256((__m256i *)(buf + j + L),
            _pack_i32_to_i16(d_lo, d_hi));
    }
    for (; j < end; j++) {
        int32_t t = buf[j], s = buf[j + L];
        int32_t un = t + s, vn = mont_reduce_16((int32_t)zis * (t - s));
        if (un >  NTT_Q/2) un -= NTT_Q;
        if (un < -NTT_Q/2) un += NTT_Q;
        if (vn >  NTT_Q/2) vn -= NTT_Q;
        if (vn < -NTT_Q/2) vn += NTT_Q;
        buf[j] = (int16_t)un; buf[j + L] = (int16_t)vn;
    }
}

#define _NTT_CT_LEVEL(buf, start, L, zs)  _ct_avx2_i32(buf, start, L, zs)
#define _NTT_GS_LEVEL(buf, start, L, zis) _gs_avx2_i32(buf, start, L, zis)
#define _NTT_AVX_THRESHOLD 16

#endif /* NTT_USE_I16_BUTTERFLY */

/* ── Forward NTT (plain [0,q) → Montgomery centered) ────────────────────── */
static void ntt_inplace(int32_t r[NTT_N])
{
    int16_t buf[NTT_N];
    int i, L, start, k;

    for (i = 0; i < NTT_N; i++) {
        int32_t v = (r[i] > NTT_Q/2) ? (r[i] - NTT_Q) : r[i];
        int32_t m = to_mont_16(v);
        if (m >  NTT_Q/2) m -= NTT_Q;
        if (m < -NTT_Q/2) m += NTT_Q;
        buf[i] = (int16_t)m;
    }

    k = 1;
    for (L = NTT_N / 2; L >= 1; L >>= 1) {
        for (start = 0; start < NTT_N; start += 2 * L) {
            int16_t zs = _ntt_zetas_m16[k++];
            if (L >= _NTT_AVX_THRESHOLD) {
                _NTT_CT_LEVEL(buf, start, L, zs);
            } else {
                int j;
                for (j = start; j < start + L; j++) {
                    int32_t t = mont_reduce_16((int32_t)zs * buf[j + L]);
                    int32_t u = buf[j], un = u + t, vn = u - t;
                    if (un >  NTT_Q/2) un -= NTT_Q;
                    if (un < -NTT_Q/2) un += NTT_Q;
                    if (vn >  NTT_Q/2) vn -= NTT_Q;
                    if (vn < -NTT_Q/2) vn += NTT_Q;
                    buf[j] = (int16_t)un; buf[j + L] = (int16_t)vn;
                }
            }
        }
    }
    for (i = 0; i < NTT_N; i++) r[i] = (int32_t)buf[i];
}

/* ── Inverse NTT (Montgomery centered → plain [0,q)) ────────────────────── */
static void invntt_inplace(int32_t r[NTT_N])
{
    int16_t buf[NTT_N];
    int i, L, start, k;

    for (i = 0; i < NTT_N; i++) buf[i] = (int16_t)r[i];

    for (L = 1; L < NTT_N; L <<= 1) {
        k = NTT_N / (2 * L);
        for (start = 0; start < NTT_N; start += 2 * L) {
            int16_t zis = _ntt_zetas_inv_m16[k++];
            if (L >= _NTT_AVX_THRESHOLD) {
                _NTT_GS_LEVEL(buf, start, L, zis);
            } else {
                int j;
                for (j = start; j < start + L; j++) {
                    int32_t t = buf[j], s = buf[j + L];
                    int32_t un = t + s;
                    if (un >  NTT_Q/2) un -= NTT_Q;
                    if (un < -NTT_Q/2) un += NTT_Q;
                    buf[j] = (int16_t)un;
                    int32_t vn = mont_reduce_16((int32_t)zis * (t - s));
                    if (vn >  NTT_Q/2) vn -= NTT_Q;
                    if (vn < -NTT_Q/2) vn += NTT_Q;
                    buf[j + L] = (int16_t)vn;
                }
            }
        }
    }
    for (i = 0; i < NTT_N; i++) {
        int32_t v = mont_reduce_16((int32_t)buf[i] * NTT_N_INV_16);
        if (v < 0)      v += NTT_Q;
        if (v >= NTT_Q) v -= NTT_Q;
        r[i] = v;
    }
}


/* ── Batch forward NTT (piste 5) ────────────────────────────────────────────
 * Applies ntt_inplace to n polynomials simultaneously, iterating each
 * butterfly level across ALL n polys before advancing to the next level.
 * This loads each zeta entry exactly ONCE per level (vs n times with
 * sequential calls) and keeps all n working sets in L1 cache together.
 * Max batch size: NTT_BATCH_MAX >= K + K*K = 6 for K=2. */
#define NTT_BATCH_MAX 8
static void ntt_inplace_batch(int32_t (*polys)[NTT_N], int n)
{
    int16_t bufs[NTT_BATCH_MAX][NTT_N];
    int k, L, start, ki, i, j;

    for (k = 0; k < n; k++) {
        for (i = 0; i < NTT_N; i++) {
            int32_t v = (polys[k][i] > NTT_Q/2) ? (polys[k][i] - NTT_Q) : polys[k][i];
            int32_t m = to_mont_16(v);
            if (m >  NTT_Q/2) m -= NTT_Q;
            if (m < -NTT_Q/2) m += NTT_Q;
            bufs[k][i] = (int16_t)m;
        }
    }

    ki = 1;
    for (L = NTT_N / 2; L >= 1; L >>= 1) {
        for (start = 0; start < NTT_N; start += 2 * L) {
            int16_t zs = _ntt_zetas_m16[ki++];
            for (k = 0; k < n; k++) {
                if (L >= _NTT_AVX_THRESHOLD) {
                    _NTT_CT_LEVEL(bufs[k], start, L, zs);
                } else {
                    for (j = start; j < start + L; j++) {
                        int32_t t = mont_reduce_16((int32_t)zs * bufs[k][j + L]);
                        int32_t u = bufs[k][j], un = u + t, vn = u - t;
                        if (un >  NTT_Q/2) un -= NTT_Q;
                        if (un < -NTT_Q/2) un += NTT_Q;
                        if (vn >  NTT_Q/2) vn -= NTT_Q;
                        if (vn < -NTT_Q/2) vn += NTT_Q;
                        bufs[k][j] = (int16_t)un;
                        bufs[k][j + L] = (int16_t)vn;
                    }
                }
            }
        }
    }

    for (k = 0; k < n; k++)
        for (i = 0; i < NTT_N; i++) polys[k][i] = (int32_t)bufs[k][i];
}

#endif /* NAIBI_NTT_AVX2_H */
