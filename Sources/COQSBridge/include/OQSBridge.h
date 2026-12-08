#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ML-KEM-768 (FIPS 203) key encapsulation.
// Length queries return 0 when the algorithm is unavailable in this build.
size_t kem_mlkem768_public_key_length(void);
size_t kem_mlkem768_secret_key_length(void);
size_t kem_mlkem768_ciphertext_length(void);
size_t kem_mlkem768_shared_secret_length(void);

int kem_mlkem768_keypair(uint8_t* pub, uint8_t* sec);
int kem_mlkem768_encap(const uint8_t* pub, uint8_t* ct, uint8_t* ss);
int kem_mlkem768_decap(const uint8_t* sec, const uint8_t* ct, uint8_t* ss);

// ML-DSA-44 (FIPS 204) digital signatures.
size_t dsa_mldsa44_public_key_length(void);
size_t dsa_mldsa44_secret_key_length(void);
size_t dsa_mldsa44_signature_max_length(void);

int dsa_mldsa44_keypair(uint8_t* pub, uint8_t* sec);
int dsa_mldsa44_sign(const uint8_t* sec,
                     const uint8_t* msg, size_t msg_len,
                     uint8_t* sig, size_t* sig_len);
int dsa_mldsa44_verify(const uint8_t* pub,
                       const uint8_t* msg, size_t msg_len,
                       const uint8_t* sig, size_t sig_len);

#ifdef __cplusplus
}
#endif
