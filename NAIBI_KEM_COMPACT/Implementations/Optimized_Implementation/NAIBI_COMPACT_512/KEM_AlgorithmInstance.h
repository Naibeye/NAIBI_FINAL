#ifndef KEM_ALGORITHM_INSTANCE_H
#define KEM_ALGORITHM_INSTANCE_H

#define OUTPUT_BLANK_TEST_VECTORS 0

/* Compact one-row variant — NAIBI-compact-512 (k=2, n=2048, q=40961, d_t=13, d_u=13, NGCC-512)
 * |pk|=6688 B, |ct|=6720 B, |sk|=7776 B, hint=32 B */
#define ALGORITHM_INSTANCE "NAIBI-compact-512"
#define KAT_INSTANCE_SUBDIR "NAIBI_COMPACT_512"
#define NAIBI_LEVEL 7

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
