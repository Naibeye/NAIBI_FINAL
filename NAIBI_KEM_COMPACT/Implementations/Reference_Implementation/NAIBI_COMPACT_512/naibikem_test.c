/*
Standalone functional tests for NAIBI-compact-512 (NGCC-512) compact reference implementation.

Exercises:
  1. KEM round-trip (keygen -> encaps -> decaps) over many trials.
  2. Implicit rejection: a tampered ciphertext must yield a different shared
     secret (FO transform sanity check).
  3. Reproducibility: re-seeding the DRNG with the same seed yields the same
     public key, ciphertext and shared secret.

Build (from this directory):
    gcc -std=c99 -O2 -Wall -o naibikem_test \
        naibikem_test.c KEM_AlgorithmInstance.c drng.c auxfunc.c
Run:
    ./naibikem_test
Exit 0 on success, non-zero on failure.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "KEM_AlgorithmInstance.h"
#include "drng.h"

#define TRIALS 50
#define SEED_LEN_BYTES 64

DRNG_ctx drng_algorithm;

static void hexdump(const char *tag, const unsigned char *buf, size_t n)
{
	printf("%s (%zu): ", tag, n);
	size_t lim = n < 16 ? n : 16;
	for (size_t i = 0; i < lim; i++) printf("%02X", buf[i]);
	if (n > lim) printf("...");
	printf("\n");
}

static int test_round_trip(int trial)
{
	unsigned long long pk_len = kem_get_pk_len_bytes();
	unsigned long long sk_len = kem_get_sk_len_bytes();
	unsigned long long ct_len = kem_get_ct_len_bytes();
	unsigned long long ss_len = kem_get_ss_len_bytes();

	unsigned char *pk = malloc(pk_len);
	unsigned char *sk = malloc(sk_len);
	unsigned char *ct = malloc(ct_len);
	unsigned char *ss_e = malloc(ss_len);
	unsigned char *ss_d = malloc(ss_len);

	int rc = 0;
	if (kem_keygen(pk, &pk_len, sk, &sk_len)) { rc = -1; goto done; }
	if (kem_enc(pk, pk_len, ss_e, &ss_len, ct, &ct_len)) { rc = -2; goto done; }
	if (kem_dec(sk, sk_len, ct, ct_len, ss_d, &ss_len)) { rc = -3; goto done; }
	if (memcmp(ss_e, ss_d, ss_len) != 0) { rc = -4; goto done; }

	if (trial == 0) {
		printf("[round-trip] sizes pk=%llu sk=%llu ct=%llu ss=%llu\n",
		       pk_len, sk_len, ct_len, ss_len);
		hexdump("  ss", ss_e, ss_len);
	}

	/* Implicit rejection: flip a single bit in ct and check ss differs. */
	unsigned char *ct2 = malloc(ct_len);
	unsigned char *ss_r = malloc(ss_len);
	memcpy(ct2, ct, ct_len);
	ct2[0] ^= 0x01;
	if (kem_dec(sk, sk_len, ct2, ct_len, ss_r, &ss_len)) { rc = -5; }
	else if (memcmp(ss_e, ss_r, ss_len) == 0) { rc = -6; }
	free(ct2); free(ss_r);

done:
	free(pk); free(sk); free(ct); free(ss_e); free(ss_d);
	return rc;
}

static int test_reproducibility(void)
{
	unsigned char seed[SEED_LEN_BYTES];
	memset(seed, 0xA5, SEED_LEN_BYTES);

	unsigned long long pk_len = kem_get_pk_len_bytes();
	unsigned long long sk_len = kem_get_sk_len_bytes();
	unsigned long long ct_len = kem_get_ct_len_bytes();
	unsigned long long ss_len = kem_get_ss_len_bytes();

	unsigned char *pk1 = malloc(pk_len), *pk2 = malloc(pk_len);
	unsigned char *sk1 = malloc(sk_len), *sk2 = malloc(sk_len);
	unsigned char *ct1 = malloc(ct_len), *ct2 = malloc(ct_len);
	unsigned char *ss1 = malloc(ss_len), *ss2 = malloc(ss_len);

	init_random_number(&drng_algorithm, seed, SEED_LEN_BYTES);
	kem_keygen(pk1, &pk_len, sk1, &sk_len);
	kem_enc(pk1, pk_len, ss1, &ss_len, ct1, &ct_len);

	init_random_number(&drng_algorithm, seed, SEED_LEN_BYTES);
	kem_keygen(pk2, &pk_len, sk2, &sk_len);
	kem_enc(pk2, pk_len, ss2, &ss_len, ct2, &ct_len);

	int rc = 0;
	if (memcmp(pk1, pk2, pk_len) != 0) rc = -1;
	if (memcmp(sk1, sk2, sk_len) != 0) rc = -2;
	if (memcmp(ct1, ct2, ct_len) != 0) rc = -3;
	if (memcmp(ss1, ss2, ss_len) != 0) rc = -4;

	free(pk1); free(pk2); free(sk1); free(sk2);
	free(ct1); free(ct2); free(ss1); free(ss2);
	return rc;
}

int main(void)
{
	unsigned char seed[SEED_LEN_BYTES];
	for (int i = 0; i < SEED_LEN_BYTES; i += 4) memcpy(seed + i, "test", 4);
	init_random_number(&drng_algorithm, seed, SEED_LEN_BYTES);

	printf("NAIBI-compact-512 (NGCC-512) compact reference test\n");
	printf("====================================================\n");

	int failures = 0;
	for (int i = 0; i < TRIALS; i++) {
		int rc = test_round_trip(i);
		if (rc != 0) {
			printf("[round-trip] trial %d FAILED rc=%d\n", i, rc);
			failures++;
		}
	}
	printf("[round-trip] %d/%d trials passed (incl. implicit rejection)\n",
	       TRIALS - failures, TRIALS);

	int rc = test_reproducibility();
	if (rc == 0) printf("[reproducibility] PASS\n");
	else { printf("[reproducibility] FAIL rc=%d\n", rc); failures++; }

	if (failures == 0) {
		printf("\nALL TESTS PASSED\n");
		return 0;
	}
	printf("\n%d FAILURE(S)\n", failures);
	return 1;
}
