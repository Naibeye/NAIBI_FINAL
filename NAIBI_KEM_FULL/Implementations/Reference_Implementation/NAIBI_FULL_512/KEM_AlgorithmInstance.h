/*
The software is provided by the Institute of Commercial Cryptography Standards
(ICCS), and is used for algorithm submissions in the Next-generation Commercial
Cryptographic Algorithms Program (NGCC).

ICCS doesn't represent or warrant that the operation of the software will be
uninterrupted or error-free in all cases. ICCS will take no responsibility for
the use of the software or the results thereof, if the software is used for any
other purposes.
*/

#ifndef KEM_ALGORITHM_INSTANCE_H
#define KEM_ALGORITHM_INSTANCE_H

// Set "OUTPUT_BLANK_TEST_VECTORS" as 0 to generate test vector files
// Set "OUTPUT_BLANK_TEST_VECTORS" as 1 to generate blank template (default)
#define OUTPUT_BLANK_TEST_VECTORS 0

// Set "ALGORITHM_INSTANCE" as your algorithm instance name (no more than 64 bytes)
// Only letters, numbers, '-' or '_' are permitted
#define ALGORITHM_INSTANCE "NAIBI-512"
#define KAT_INSTANCE_SUBDIR "NAIBI_FULL_512"

// Parameter set selector:
//   1 (NAIBI-I,   k=2, n=512,  q=19457, NGCC-128)
//   5 (NAIBI-V,   k=2, n=1024, q=40961, NGCC-256)
//   7 (NAIBI-512, k=2, n=2048, q=40961, NGCC-512)
// Layout: pk = seed_A || Compress(t = A*rho(s)+rho(e), d_t)
//            ct = Compress(u, d_u) || hint(k^2 n bits) || c(32 bytes)
//            ss = KDF(Kbar || H(ct))     via FO-perp on NAIBI-PKE-OTP
#define NAIBI_LEVEL 7

#ifdef __cplusplus
extern "C"
{
#endif

	/// @brief Obtain the claimed byte length of the public key
	unsigned long long kem_get_pk_len_bytes();

	/// @brief Obtain the claimed byte length of the private key
	unsigned long long kem_get_sk_len_bytes();

	/// @brief Obtain the claimed byte length of the shared secret key
	unsigned long long kem_get_ss_len_bytes();

	/// @brief Obtain the claimed byte length of the ciphertext
	unsigned long long kem_get_ct_len_bytes();

	/// @brief Key generate
	int kem_keygen(
		unsigned char *pk, unsigned long long *pk_len_bytes,
		unsigned char *sk, unsigned long long *sk_len_bytes);

	/// @brief Encapsulate
	int kem_enc(
		unsigned char *pk, unsigned long long pk_len_bytes,
		unsigned char *ss, unsigned long long *ss_len_bytes,
		unsigned char *ct, unsigned long long *ct_len_bytes);

	/// @brief Decapsulate (implicit rejection)
	int kem_dec(
		unsigned char *sk, unsigned long long sk_len_bytes,
		unsigned char *ct, unsigned long long ct_len_bytes,
		unsigned char *ss, unsigned long long *ss_len_bytes);

	/* ---- Underlying CPA-secure PKE (NAIBI-PKE-OTP) ----------------------
	 * Same primitive the KEM is built on, exposed with a PKE-style API.
	 * The PKE secret key is just the ternary secret s (pke_get_sk_len_bytes,
	 * smaller than the KEM sk); pk/ct formats are identical to the KEM's. */

	/// @brief Byte length of the PKE public key
	unsigned long long pke_get_pk_len_bytes();

	/// @brief Byte length of the PKE private key (the bare secret s)
	unsigned long long pke_get_sk_len_bytes();

	/// @brief Byte length of the PKE ciphertext
	unsigned long long pke_get_ct_len_bytes();

	/// @brief Byte length of the (fixed) PKE plaintext message
	unsigned long long pke_get_msg_len_bytes();

	/// @brief PKE key generation
	int pke_keygen(
		unsigned char *pk, unsigned long long *pk_len_bytes,
		unsigned char *sk, unsigned long long *sk_len_bytes);

	/// @brief PKE encryption of a fixed-length message (randomness from drng_algorithm)
	int pke_encrypt(
		unsigned char *pk, unsigned long long pk_len_bytes,
		unsigned char *msg, unsigned long long msg_len_bytes,
		unsigned char *ct, unsigned long long *ct_len_bytes);

	/// @brief PKE decryption (returns 0 on success)
	int pke_decrypt(
		unsigned char *sk, unsigned long long sk_len_bytes,
		unsigned char *ct, unsigned long long ct_len_bytes,
		unsigned char *msg, unsigned long long *msg_len_bytes);

#ifdef __cplusplus
}
#endif
#endif
