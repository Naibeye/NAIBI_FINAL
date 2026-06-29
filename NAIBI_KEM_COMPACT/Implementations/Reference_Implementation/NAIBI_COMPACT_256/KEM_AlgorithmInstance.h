#ifndef KEM_ALGORITHM_INSTANCE_H
#define KEM_ALGORITHM_INSTANCE_H

#define OUTPUT_BLANK_TEST_VECTORS 0

/* Compact one-row variant — NAIBI-compact-V (k=2, n=1024, q=40961, d_t=12, d_u=12, NGCC-256)
 * |pk|=3104 B, |ct|=3136 B, |sk|=3680 B, hint=32 B */
#define ALGORITHM_INSTANCE "NAIBI-compact-V"
#define KAT_INSTANCE_SUBDIR "NAIBI_COMPACT_256"
#define NAIBI_LEVEL 5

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
