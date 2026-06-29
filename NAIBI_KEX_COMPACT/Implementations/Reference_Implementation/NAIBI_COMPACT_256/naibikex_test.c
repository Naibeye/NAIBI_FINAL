/*
Standalone functional tests for the NAIBI-KEX full reference implementation.

Exercises the NI-DH-ES (Algorithm 4) one-pass ephemeral-static key exchange end to end:
  1. Full protocol round-trip (init_B -> pass1_A -> derive_B) over many
     trials; the initiator and responder shared secrets must match.
  2. Reproducibility: re-seeding the DRNG with the same seed yields identical
     messages and shared secret.
  3. Independence: two runs with fresh DRNG state produce different session
     keys (ephemeral key pairs differ).

Build (from this directory):
    gcc -std=c99 -O2 -Wall -o naibikex_test \
        naibikex_test.c KEX_AlgorithmInstance.c drng.c auxfunc.c
Run:
    ./naibikex_test
Exit 0 on success, non-zero on failure.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEX_AlgorithmInstance.h"
#include "drng.h"

#define TRIALS 50
#define SEED_LEN_BYTES 64

DRNG_ctx drng_algorithm;

static void hexdump(const char *tag, const unsigned char *buf, unsigned long long n)
{
	printf("%s (%llu): ", tag, n);
	unsigned long long lim = n < 16 ? n : 16;
	for (unsigned long long i = 0; i < lim; i++) printf("%02X", buf[i]);
	if (n > lim) printf("...");
	printf("\n");
}

/* Run one full exchange; on success copies the shared secret to ss_out
 * (caller-sized ss_len) and returns 0.  Negative return on any failure. */
static int run_exchange(unsigned char *ss_out, unsigned long long *ss_out_len)
{
	unsigned long long pka_len = kex_get_pk_len_bytes();
	unsigned long long ska_len = kex_get_sk_len_bytes();
	unsigned long long sta_len = kex_get_sta_len_bytes();
	unsigned long long stb_len = kex_get_stb_len_bytes();
	unsigned long long ss_len  = kex_get_ss_len_bytes();
	unsigned long long msg_len = kex_get_total_msg_len_bytes();

	unsigned char *pka = malloc(pka_len ? pka_len : 1);
	unsigned char *ska = malloc(ska_len ? ska_len : 1);
	unsigned char *pkb = malloc(pka_len ? pka_len : 1);
	unsigned char *skb = malloc(ska_len ? ska_len : 1);
	unsigned char *sta = malloc(sta_len ? sta_len : 1);
	unsigned char *stb = malloc(stb_len ? stb_len : 1);
	unsigned char *m1  = malloc(msg_len);
	unsigned char *m2  = malloc(msg_len);
	unsigned char *ssa = malloc(ss_len);
	unsigned char *ssb = malloc(ss_len);

	unsigned long long m1_len = 0, m2_len = 0, ssa_len = 0, ssb_len = 0;
	int rc = 0;

	if (kex_init_a(pka, &pka_len, ska, &ska_len, sta, &sta_len) < 0) { rc = -1; goto done; }
	if (kex_init_b(pkb, &pka_len, skb, &ska_len, stb, &stb_len) < 0) { rc = -2; goto done; }

	if (kex_generate_pass1_msg_a(ska, ska_len, pkb, pka_len,
	                             sta, &sta_len, m1, &m1_len) < 0) { rc = -3; goto done; }
	if (kex_generate_pass2_msg_b(skb, ska_len, pka, pka_len, m1, m1_len,
	                             stb, &stb_len, m2, &m2_len) < 0) { rc = -4; goto done; }

	if (kex_derive_ss_a(ska, ska_len, pkb, pka_len, m2, m2_len,
	                    sta, sta_len, ssa, &ssa_len) < 0) { rc = -5; goto done; }
	if (kex_derive_ss_b(skb, ska_len, pka, pka_len, m1, m1_len,
	                    stb, stb_len, ssb, &ssb_len) < 0) { rc = -6; goto done; }

	if (ssa_len != ssb_len || memcmp(ssa, ssb, ssa_len) != 0) { rc = -7; goto done; }

	if (ss_out) { memcpy(ss_out, ssa, (size_t)ssa_len); *ss_out_len = ssa_len; }

done:
	free(pka); free(ska); free(pkb); free(skb); free(sta); free(stb);
	free(m1); free(m2); free(ssa); free(ssb);
	return rc;
}

static int test_reproducibility(void)
{
	unsigned char seed[SEED_LEN_BYTES];
	unsigned long long ss_len = kex_get_ss_len_bytes();
	unsigned char *ss1 = malloc(ss_len), *ss2 = malloc(ss_len);
	unsigned long long l1 = 0, l2 = 0;
	int rc = 0;

	memset(seed, 0xA5, SEED_LEN_BYTES);
	init_random_number(&drng_algorithm, seed, SEED_LEN_BYTES);
	if (run_exchange(ss1, &l1)) { rc = -1; goto done; }

	init_random_number(&drng_algorithm, seed, SEED_LEN_BYTES);
	if (run_exchange(ss2, &l2)) { rc = -2; goto done; }

	if (l1 != l2 || memcmp(ss1, ss2, (size_t)l1) != 0) rc = -3;

done:
	free(ss1); free(ss2);
	return rc;
}

int main(void)
{
	unsigned char seed[SEED_LEN_BYTES];
	unsigned long long ss_len = kex_get_ss_len_bytes();
	unsigned char *ss_prev = malloc(ss_len), *ss_cur = malloc(ss_len);
	unsigned long long lp = 0, lc = 0;
	int failures = 0, distinct = 0;

	for (int i = 0; i < SEED_LEN_BYTES; i += 4) memcpy(seed + i, "test", 4);
	init_random_number(&drng_algorithm, seed, SEED_LEN_BYTES);

	printf("NAIBI-KEX (%s) full reference test\n", ALGORITHM_INSTANCE);
	printf("=======================================\n");
	printf("[sizes] passes=%llu pk=%llu sk=%llu sta=%llu stb=%llu ss=%llu msg<=%llu\n",
	       kex_get_passes_num(), kex_get_pk_len_bytes(), kex_get_sk_len_bytes(),
	       kex_get_sta_len_bytes(), kex_get_stb_len_bytes(),
	       kex_get_ss_len_bytes(), kex_get_total_msg_len_bytes());

	for (int i = 0; i < TRIALS; i++) {
		int rc = run_exchange(ss_cur, &lc);
		if (rc != 0) {
			printf("[round-trip] trial %d FAILED rc=%d\n", i, rc);
			failures++;
			continue;
		}
		if (i == 0) hexdump("  ss", ss_cur, lc);
		/* ephemeral exchanges should yield distinct keys run to run */
		if (i > 0 && (lp != lc || memcmp(ss_prev, ss_cur, (size_t)lc) != 0))
			distinct++;
		memcpy(ss_prev, ss_cur, (size_t)lc); lp = lc;
	}
	printf("[round-trip] %d/%d trials passed; %d/%d consecutive keys distinct\n",
	       TRIALS - failures, TRIALS, distinct, TRIALS - 1);
	if (distinct != TRIALS - 1) {
		printf("[independence] FAIL: ephemeral keys repeated\n");
		failures++;
	}

	int rc = test_reproducibility();
	if (rc == 0) printf("[reproducibility] PASS\n");
	else { printf("[reproducibility] FAIL rc=%d\n", rc); failures++; }

	free(ss_prev); free(ss_cur);

	if (failures == 0) { printf("\nALL TESTS PASSED\n"); return 0; }
	printf("\n%d FAILURE(S)\n", failures);
	return 1;
}
