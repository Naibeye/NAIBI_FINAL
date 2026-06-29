#ifndef KEM_ALGORITHM_INSTANCE_H
#define KEM_ALGORITHM_INSTANCE_H

#define OUTPUT_BLANK_TEST_VECTORS 0

/* Compact one-row variant — NAIBI-compact-I (k=2, n=512, q=19457, d_t=11, d_u=11, NGCC-128)
 * |pk|=1440 B, |ct|=1472 B, |sk|=1760 B, hint=32 B */
#define ALGORITHM_INSTANCE "NAIBI-compact-I"
#define KAT_INSTANCE_SUBDIR "NAIBI_COMPACT_128"
#define NAIBI_LEVEL 1

#ifdef __cplusplus
extern "C" {
#endif

unsigned long long kem_get_pk_len_bytes();
unsigned long long kem_get_sk_len_bytes();
unsigned long long kem_get_ss_len_bytes();
unsigned long long kem_get_ct_len_bytes();

int kem_keygen(unsigned char *pk, unsigned long long *pk_len_bytes,
               unsigned char *sk, unsigned long long *sk_len_bytes);

int kem_enc(unsigned char *pk, unsigned long long pk_len_bytes,
            unsigned char *ss, unsigned long long *ss_len_bytes,
            unsigned char *ct, unsigned long long *ct_len_bytes);

int kem_dec(unsigned char *sk, unsigned long long sk_len_bytes,
            unsigned char *ct, unsigned long long ct_len_bytes,
            unsigned char *ss, unsigned long long *ss_len_bytes);

unsigned long long pke_get_pk_len_bytes();
unsigned long long pke_get_sk_len_bytes();
unsigned long long pke_get_ct_len_bytes();
unsigned long long pke_get_msg_len_bytes();

int pke_keygen(unsigned char *pk, unsigned long long *pk_len_bytes,
               unsigned char *sk, unsigned long long *sk_len_bytes);

int pke_encrypt(unsigned char *pk, unsigned long long pk_len_bytes,
                unsigned char *msg, unsigned long long msg_len_bytes,
                unsigned char *ct, unsigned long long *ct_len_bytes);

int pke_decrypt(unsigned char *sk, unsigned long long sk_len_bytes,
                unsigned char *ct, unsigned long long ct_len_bytes,
                unsigned char *msg, unsigned long long *msg_len_bytes);

#ifdef __cplusplus
}
#endif
#endif
