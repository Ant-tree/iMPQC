#include "OQSBridge.h"
#include <oqs/oqs.h>

static size_t kem_length(size_t (*select)(const OQS_KEM*)) {
    OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!k) return 0;
    size_t v = select(k);
    OQS_KEM_free(k);
    return v;
}

static size_t kem_public_key(const OQS_KEM *k)   { return k->length_public_key; }
static size_t kem_secret_key(const OQS_KEM *k)   { return k->length_secret_key; }
static size_t kem_ciphertext(const OQS_KEM *k)   { return k->length_ciphertext; }
static size_t kem_shared_secret(const OQS_KEM *k){ return k->length_shared_secret; }

size_t kem_mlkem768_public_key_length(void)   { return kem_length(kem_public_key); }
size_t kem_mlkem768_secret_key_length(void)   { return kem_length(kem_secret_key); }
size_t kem_mlkem768_ciphertext_length(void)   { return kem_length(kem_ciphertext); }
size_t kem_mlkem768_shared_secret_length(void){ return kem_length(kem_shared_secret); }

int kem_mlkem768_keypair(uint8_t* pub, uint8_t* sec) {
    OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!k) return -1;
    int rc = OQS_KEM_keypair(k, pub, sec);
    OQS_KEM_free(k);
    return rc;
}

int kem_mlkem768_encap(const uint8_t* pub, uint8_t* ct, uint8_t* ss) {
    OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!k) return -1;
    int rc = OQS_KEM_encaps(k, ct, ss, pub);
    OQS_KEM_free(k);
    return rc;
}

int kem_mlkem768_decap(const uint8_t* sec, const uint8_t* ct, uint8_t* ss) {
    OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!k) return -1;
    int rc = OQS_KEM_decaps(k, ss, ct, sec);
    OQS_KEM_free(k);
    return rc;
}

static size_t sig_length(size_t (*select)(const OQS_SIG*)) {
    OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
    if (!s) return 0;
    size_t v = select(s);
    OQS_SIG_free(s);
    return v;
}

static size_t sig_public_key(const OQS_SIG *s) { return s->length_public_key; }
static size_t sig_secret_key(const OQS_SIG *s) { return s->length_secret_key; }
static size_t sig_signature(const OQS_SIG *s)  { return s->length_signature; }

size_t dsa_mldsa44_public_key_length(void)    { return sig_length(sig_public_key); }
size_t dsa_mldsa44_secret_key_length(void)    { return sig_length(sig_secret_key); }
size_t dsa_mldsa44_signature_max_length(void) { return sig_length(sig_signature); }

int dsa_mldsa44_keypair(uint8_t* pub, uint8_t* sec) {
    OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
    if (!s) return -1;
    int rc = OQS_SIG_keypair(s, pub, sec);
    OQS_SIG_free(s);
    return rc;
}

int dsa_mldsa44_sign(const uint8_t* sec, const uint8_t* msg, size_t msg_len,
                     uint8_t* sig, size_t* sig_len) {
    OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
    if (!s) return -1;
    int rc = OQS_SIG_sign(s, sig, sig_len, msg, msg_len, sec);
    OQS_SIG_free(s);
    return rc;
}

int dsa_mldsa44_verify(const uint8_t* pub, const uint8_t* msg, size_t msg_len,
                       const uint8_t* sig, size_t sig_len) {
    OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
    if (!s) return -1;
    int rc = OQS_SIG_verify(s, msg, msg_len, sig, sig_len, pub);
    OQS_SIG_free(s);
    return rc;
}
