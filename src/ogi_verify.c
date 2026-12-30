/*
 * src/ogi_verify.c
 * SPDX-License-Identifier: MIT
 *
 * Zero-libtss2 (OpenSSL libcrypto-only) TPM 2.0 Quote, MakeCredential,
 * EK X.509 Certificate, and TCG Event Log verifier library.
 */
#define _GNU_SOURCE
#include "../include/ogi_verify.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#define TPM2_GENERATED_VALUE          0xFF544347U
#define TPM2_ST_ATTEST_QUOTE          0x8018U
#define TPM2_ALG_RSA_ID               0x0001U
#define TPM2_ALG_AES_ID               0x0006U
#define TPM2_ALG_SHA256_ID            0x000BU
#define TPM2_ALG_NULL_ID              0x0010U
#define TPM2_ALG_CFB_ID               0x0043U

/* TCG EK Credential Profile required/forbidden TPMA_OBJECT flags */
#define TPM2_EK_REQUIRED_ATTRS        0x000300B2U
#define TPM2_ATTR_SIGN_ENCRYPT        0x00040000U

#define EV_NO_ACTION                  0x00000003U
#define EV_SEPARATOR                  0x00000004U
#define EV_EVENT_TAG                  0x00000006U
#define EV_IPL                        0x0000000DU
#define EV_EFI_VARIABLE_DRIVER_CONFIG 0x80000001U

#define TCG_ALG_SHA1                  0x0004U
#define TCG_ALG_SHA256                0x000BU
#define TCG_ALG_SHA384                0x000CU
#define TCG_ALG_SHA512                0x000DU
#define TCG_ALG_SM3_256               0x0012U

static uint16_t rd_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint64_t rd_be64(const uint8_t *p)
{
    return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

static void wr_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xffU);
    p[1] = (uint8_t)(v & 0xffU);
}

static void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xffU);
    p[1] = (uint8_t)((v >> 16) & 0xffU);
    p[2] = (uint8_t)((v >> 8) & 0xffU);
    p[3] = (uint8_t)(v & 0xffU);
}

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p)
{
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static void set_err(char *err_out, size_t err_cap, const char *msg)
{
    if (err_out && err_cap > 0) {
        snprintf(err_out, err_cap, "%s", msg);
    }
}

static size_t tcg_digest_size(uint16_t alg)
{
    switch (alg) {
    case TCG_ALG_SHA1:    return 20;
    case TCG_ALG_SHA256:  return 32;
    case TCG_ALG_SHA384:  return 48;
    case TCG_ALG_SHA512:  return 64;
    case TCG_ALG_SM3_256: return 32;
    default:              return 0;
    }
}

bool ogi_compute_bound_qualifying_data(const uint8_t nonce[32],
                                       uint32_t posture_mask,
                                       uint32_t ebpf_active,
                                       uint8_t out_digest[32])
{
    if (!nonce || !out_digest) {
        return false;
    }
    static const char domain[] = "OGI-QUOTE-V1";
    uint8_t le_posture[4] = {
        (uint8_t)(posture_mask & 0xffU),
        (uint8_t)((posture_mask >> 8) & 0xffU),
        (uint8_t)((posture_mask >> 16) & 0xffU),
        (uint8_t)((posture_mask >> 24) & 0xffU),
    };
    uint8_t le_ebpf[4] = {
        (uint8_t)(ebpf_active & 0xffU),
        (uint8_t)((ebpf_active >> 8) & 0xffU),
        (uint8_t)((ebpf_active >> 16) & 0xffU),
        (uint8_t)((ebpf_active >> 24) & 0xffU),
    };

    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx) {
        return false;
    }
    unsigned int dlen = 0;
    bool ok = (EVP_DigestInit_ex(mctx, EVP_sha256(), NULL) == 1 &&
               EVP_DigestUpdate(mctx, domain, 12) == 1 &&
               EVP_DigestUpdate(mctx, nonce, 32) == 1 &&
               EVP_DigestUpdate(mctx, le_posture, 4) == 1 &&
               EVP_DigestUpdate(mctx, le_ebpf, 4) == 1 &&
               EVP_DigestFinal_ex(mctx, out_digest, &dlen) == 1 &&
               dlen == 32);
    EVP_MD_CTX_free(mctx);
    return ok;
}

int ogi_parse_ek_ak_blob(const uint8_t *blob, size_t blob_len,
                         struct ogi_ek_ak_parsed *out)
{
    if (!blob || !out || blob_len < sizeof(struct sud_tpm_ek_ak_info)) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    struct sud_tpm_ek_ak_info info;
    memcpy(&info, blob, sizeof(info));
    if (info.magic != SUD_EK_AK_MAGIC || info.version != SUD_EK_AK_VERSION) {
        return -1;
    }
    size_t expect = sizeof(info) + (size_t)info.ek_pub_len + (size_t)info.ek_cert_len +
                    (size_t)info.ak_pub_len + (size_t)info.ak_name_len;
    if (expect != blob_len || info.ek_pub_len == 0 || info.ak_pub_len != 65 ||
        info.ak_name_len < 34) {
        return -1;
    }

    size_t off = sizeof(info);
    out->flags       = info.flags;
    out->ek_pub      = blob + off; out->ek_pub_len  = info.ek_pub_len;  off += info.ek_pub_len;
    out->ek_cert     = (info.ek_cert_len > 0) ? (blob + off) : NULL;
    out->ek_cert_len = info.ek_cert_len;                                 off += info.ek_cert_len;
    out->ak_pub      = blob + off; out->ak_pub_len  = info.ak_pub_len;  off += info.ak_pub_len;
    out->ak_name     = blob + off; out->ak_name_len = info.ak_name_len;
    return 0;
}

/* Parse marshaled TPM2B_PUBLIC of an RSA-2048 TCG EK into an OpenSSL EVP_PKEY. */
static EVP_PKEY *parse_tpm2b_public_rsa_ek(const uint8_t *buf, size_t len,
                                           uint16_t *sym_bits_out,
                                           char *err_out, size_t err_cap)
{
    if (!buf || len < 32) {
        set_err(err_out, err_cap, "EK TPM2B_PUBLIC too small");
        return NULL;
    }
    size_t off = 0;
    uint16_t pub_size = rd_be16(buf + off); off += 2;
    if (2U + (size_t)pub_size != len) {
        set_err(err_out, err_cap, "EK TPM2B_PUBLIC size mismatch or trailing bytes");
        return NULL;
    }
    size_t end = 2U + (size_t)pub_size;

    if (off + 10 > end) {
        set_err(err_out, err_cap, "EK TPMT_PUBLIC header truncated");
        return NULL;
    }
    uint16_t type = rd_be16(buf + off); off += 2;
    uint16_t name_alg = rd_be16(buf + off); off += 2;
    uint32_t obj_attrs = rd_be32(buf + off); off += 4;
    if ((obj_attrs & TPM2_EK_REQUIRED_ATTRS) != TPM2_EK_REQUIRED_ATTRS ||
        (obj_attrs & TPM2_ATTR_SIGN_ENCRYPT) != 0) {
        set_err(err_out, err_cap, "EK TPMT_PUBLIC objectAttributes fail TCG EK profile");
        return NULL;
    }
    uint16_t auth_len = rd_be16(buf + off); off += 2;
    if (off + auth_len > end) {
        set_err(err_out, err_cap, "EK authPolicy truncated");
        return NULL;
    }
    off += auth_len;

    if (type != TPM2_ALG_RSA_ID || name_alg != TPM2_ALG_SHA256_ID) {
        set_err(err_out, err_cap, "Only RSA SHA-256 TCG EK is supported");
        return NULL;
    }

    /* TPMS_RSA_PARMS: symmetric(6) + scheme(2) + keyBits(2) + exponent(4) */
    if (off + 14 > end) {
        set_err(err_out, err_cap, "EK TPMS_RSA_PARMS truncated");
        return NULL;
    }
    uint16_t sym_alg = rd_be16(buf + off); off += 2;
    if (sym_alg != TPM2_ALG_AES_ID) {
        set_err(err_out, err_cap, "EK symmetric algorithm is not AES");
        return NULL;
    }
    uint16_t sym_bits = rd_be16(buf + off); off += 2;
    uint16_t sym_mode = rd_be16(buf + off); off += 2;
    uint16_t scheme   = rd_be16(buf + off); off += 2;
    uint16_t key_bits = rd_be16(buf + off); off += 2;
    uint32_t exponent = rd_be32(buf + off); off += 4;

    if (sym_bits != 128 || sym_mode != TPM2_ALG_CFB_ID ||
        scheme != TPM2_ALG_NULL_ID || key_bits != 2048) {
        set_err(err_out, err_cap, "Unsupported EK RSA/AES parameters (expected RSA-2048 AES-128-CFB)");
        return NULL;
    }
    if (exponent == 0) {
        exponent = 65537U;
    } else if (exponent < 3U || (exponent & 1U) == 0) {
        set_err(err_out, err_cap, "Invalid EK RSA public exponent");
        return NULL;
    }

    if (off + 2 > end) {
        set_err(err_out, err_cap, "EK RSA modulus length missing");
        return NULL;
    }
    uint16_t mod_len = rd_be16(buf + off); off += 2;
    if (mod_len != 256 || off + mod_len != end) {
        set_err(err_out, err_cap, "EK RSA modulus invalid/truncated or trailing data");
        return NULL;
    }
    const uint8_t *mod = buf + off;

    BIGNUM *bn_n = BN_bin2bn(mod, mod_len, NULL);
    BIGNUM *bn_e = BN_new();
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;

    if (!bn_n || !bn_e || !BN_set_word(bn_e, exponent) || !bld ||
        !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, bn_n) ||
        !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, bn_e)) {
        set_err(err_out, err_cap, "Failed to build RSA public key parameters");
        goto cleanup;
    }
    params = OSSL_PARAM_BLD_to_param(bld);
    pctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    if (!params || !pctx ||
        EVP_PKEY_fromdata_init(pctx) <= 0 ||
        EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        set_err(err_out, err_cap, "Failed to construct OpenSSL RSA EVP_PKEY");
        EVP_PKEY_free(pkey);
        pkey = NULL;
        goto cleanup;
    }

    if (sym_bits_out) {
        *sym_bits_out = sym_bits;
    }

cleanup:
    EVP_PKEY_CTX_free(pctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_free(bn_n);
    BN_free(bn_e);
    return pkey;
}

/* TPM 2.0 Part 1 §11.4.9.2 KDFa with HMAC-SHA256 */
static bool tpm2_kdfa_sha256(const uint8_t *key, size_t key_len,
                             const char *label_nul, size_t label_len,
                             const uint8_t *ctx_u, size_t ctx_u_len,
                             const uint8_t *ctx_v, size_t ctx_v_len,
                             uint32_t bits, uint8_t *out, size_t out_len)
{
    uint8_t msg[256];
    size_t pos = 0;
    if (4 + label_len + ctx_u_len + ctx_v_len + 4 > sizeof(msg)) {
        return false;
    }
    pos = 4; /* reserve counter */
    memcpy(msg + pos, label_nul, label_len); pos += label_len;
    if (ctx_u && ctx_u_len > 0) {
        memcpy(msg + pos, ctx_u, ctx_u_len); pos += ctx_u_len;
    }
    if (ctx_v && ctx_v_len > 0) {
        memcpy(msg + pos, ctx_v, ctx_v_len); pos += ctx_v_len;
    }
    wr_be32(msg + pos, bits); pos += 4;

    size_t written = 0;
    uint32_t counter = 1;
    while (written < out_len) {
        wr_be32(msg, counter++);
        uint8_t block[32];
        unsigned int blen = 0;
        if (!HMAC(EVP_sha256(), key, (int)key_len, msg, pos, block, &blen) || blen != 32) {
            return false;
        }
        size_t take = (out_len - written < 32) ? (out_len - written) : 32;
        memcpy(out + written, block, take);
        written += take;
    }
    return true;
}

int ogi_make_credential(const uint8_t *ek_pub, size_t ek_pub_len,
                        const uint8_t *ak_name, size_t ak_name_len,
                        const uint8_t *secret, size_t secret_len,
                        uint8_t *cred_blob_out, size_t *cred_blob_len_io,
                        uint8_t *enc_secret_out, size_t *enc_secret_len_io,
                        char *err_out, size_t err_cap)
{
    if (!ek_pub || !ak_name || !secret || !cred_blob_out || !cred_blob_len_io ||
        !enc_secret_out || !enc_secret_len_io ||
        ak_name_len < 34 || ak_name_len > 68 || secret_len == 0 || secret_len > 32) {
        set_err(err_out, err_cap, "Invalid ogi_make_credential arguments");
        return -1;
    }
    size_t need_cred = 34U + 2U + secret_len;
    if (*cred_blob_len_io < need_cred || *enc_secret_len_io < 256U) {
        set_err(err_out, err_cap, "Output buffer too small for MakeCredential");
        return -1;
    }

    uint16_t sym_bits = 0;
    EVP_PKEY *ek_pkey = parse_tpm2b_public_rsa_ek(ek_pub, ek_pub_len, &sym_bits, err_out, err_cap);
    if (!ek_pkey) {
        return -1;
    }

    int rc = -1;
    EVP_PKEY_CTX *ectx = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    uint8_t seed[32];
    uint8_t sym_key[16];
    uint8_t hmac_key[32];
    uint8_t cv_plain[2 + 32];
    uint8_t enc_ident[2 + 32];
    uint8_t hmac_in[2 + 32 + 68];
    uint8_t outer_hmac[32];

    if (RAND_bytes(seed, sizeof(seed)) != 1) {
        set_err(err_out, err_cap, "RAND_bytes failed");
        goto done;
    }

    /* 1. RSA-OAEP-SHA256 encrypt seed with label "IDENTITY\0" (9 bytes) */
    ectx = EVP_PKEY_CTX_new(ek_pkey, NULL);
    if (!ectx || EVP_PKEY_encrypt_init(ectx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ectx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ectx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(ectx, EVP_sha256()) <= 0) {
        set_err(err_out, err_cap, "Failed to configure RSA-OAEP context");
        goto done;
    }
    unsigned char *oaep_label = OPENSSL_malloc(9);
    if (!oaep_label) {
        set_err(err_out, err_cap, "OPENSSL_malloc failed");
        goto done;
    }
    memcpy(oaep_label, "IDENTITY", 9); /* includes trailing NUL */
    if (EVP_PKEY_CTX_set0_rsa_oaep_label(ectx, oaep_label, 9) <= 0) {
        OPENSSL_free(oaep_label);
        set_err(err_out, err_cap, "Failed to set OAEP IDENTITY label");
        goto done;
    }
    size_t enc_sec_len = *enc_secret_len_io;
    if (EVP_PKEY_encrypt(ectx, enc_secret_out, &enc_sec_len, seed, sizeof(seed)) <= 0) {
        set_err(err_out, err_cap, "RSA-OAEP encryption of seed failed");
        goto done;
    }

    /* 2. Derive AES-128-CFB symKey ("STORAGE\0") and HMAC-SHA256 hmacKey ("INTEGRITY\0") */
    if (!tpm2_kdfa_sha256(seed, sizeof(seed), "STORAGE", 8,
                          ak_name, ak_name_len, NULL, 0,
                          128U, sym_key, sizeof(sym_key)) ||
        !tpm2_kdfa_sha256(seed, sizeof(seed), "INTEGRITY", 10,
                          NULL, 0, NULL, 0,
                          256U, hmac_key, sizeof(hmac_key))) {
        set_err(err_out, err_cap, "TPM2 KDFa key derivation failed");
        goto done;
    }

    /* 3. Encrypt TPM2B_DIGEST(secret) with AES-128-CFB (zero IV) */
    wr_be16(cv_plain, (uint16_t)secret_len);
    memcpy(cv_plain + 2, secret, secret_len);
    size_t cv_len = 2U + secret_len;

    uint8_t zero_iv[16];
    memset(zero_iv, 0, sizeof(zero_iv));
    cctx = EVP_CIPHER_CTX_new();
    int outl1 = 0, outl2 = 0;
    if (!cctx ||
        EVP_EncryptInit_ex(cctx, EVP_aes_128_cfb128(), NULL, sym_key, zero_iv) != 1 ||
        EVP_EncryptUpdate(cctx, enc_ident, &outl1, cv_plain, (int)cv_len) != 1 ||
        EVP_EncryptFinal_ex(cctx, enc_ident + outl1, &outl2) != 1 ||
        (size_t)(outl1 + outl2) != cv_len) {
        set_err(err_out, err_cap, "AES-128-CFB credential encryption failed");
        goto done;
    }

    /* 4. outerHMAC = HMAC-SHA256(hmacKey, encIdentity || ak_name) */
    memcpy(hmac_in, enc_ident, cv_len);
    memcpy(hmac_in + cv_len, ak_name, ak_name_len);
    unsigned int hlen = 0;
    if (!HMAC(EVP_sha256(), hmac_key, (int)sizeof(hmac_key),
              hmac_in, cv_len + ak_name_len, outer_hmac, &hlen) || hlen != 32) {
        set_err(err_out, err_cap, "outerHMAC calculation failed");
        goto done;
    }

    /* 5. Assemble TPM2B_ID_OBJECT.credential payload: TPM2B_DIGEST(outerHMAC) || encIdentity */
    wr_be16(cred_blob_out, 32U);
    memcpy(cred_blob_out + 2, outer_hmac, 32);
    memcpy(cred_blob_out + 34, enc_ident, cv_len);

    *cred_blob_len_io = 34U + cv_len;
    *enc_secret_len_io = enc_sec_len;
    rc = 0;

done:
    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_cleanse(sym_key, sizeof(sym_key));
    OPENSSL_cleanse(hmac_key, sizeof(hmac_key));
    OPENSSL_cleanse(cv_plain, sizeof(cv_plain));
    EVP_CIPHER_CTX_free(cctx);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_free(ek_pkey);
    return rc;
}

int ogi_verify_ek_cert(const uint8_t *ek_cert_der, size_t ek_cert_len,
                       const uint8_t *ek_pub, size_t ek_pub_len,
                       const char *ca_pem_path,
                       const char *ca_pem_buf, size_t ca_pem_len,
                       char *err_out, size_t err_cap)
{
    if (!ek_cert_der || ek_cert_len == 0 || ek_cert_len > SUD_EK_AK_MAX_BYTES) {
        set_err(err_out, err_cap, "Empty or oversized EK certificate");
        return -1;
    }
    if (!ca_pem_path && (!ca_pem_buf || ca_pem_len == 0)) {
        set_err(err_out, err_cap, "No CA PEM path or buffer provided");
        return -1;
    }

    int rc = -1;
    const unsigned char *p = ek_cert_der;
    X509 *cert = d2i_X509(NULL, &p, (long)ek_cert_len);
    X509_STORE *store = NULL;
    X509_STORE_CTX *sctx = NULL;
    EVP_PKEY *ek_pkey = NULL;

    if (!cert || p != ek_cert_der + ek_cert_len) {
        set_err(err_out, err_cap, "Failed to parse DER X.509 EK certificate (or trailing bytes)");
        goto done;
    }
    if (X509_check_ca(cert) > 0) {
        set_err(err_out, err_cap, "EK certificate must be a leaf certificate (CA:TRUE rejected)");
        goto done;
    }

    /* Optional binding check: verify cert public key matches marshaled TPM2B_PUBLIC EK */
    if (ek_pub && ek_pub_len > 0) {
        ek_pkey = parse_tpm2b_public_rsa_ek(ek_pub, ek_pub_len, NULL, err_out, err_cap);
        if (!ek_pkey) {
            goto done;
        }
        EVP_PKEY *cert_pkey = X509_get0_pubkey(cert);
        if (!cert_pkey || EVP_PKEY_eq(cert_pkey, ek_pkey) != 1) {
            set_err(err_out, err_cap, "EK certificate public key does not match TPM2B_PUBLIC EK");
            goto done;
        }
    }

    store = X509_STORE_new();
    if (!store) {
        set_err(err_out, err_cap, "X509_STORE_new failed");
        goto done;
    }

    if (ca_pem_path && ca_pem_path[0]) {
        if (X509_STORE_load_file(store, ca_pem_path) != 1) {
            set_err(err_out, err_cap, "Failed to load CA PEM bundle file");
            goto done;
        }
    }
    if (ca_pem_buf && ca_pem_len > 0) {
        BIO *bio = BIO_new_mem_buf(ca_pem_buf, (int)ca_pem_len);
        if (!bio) {
            set_err(err_out, err_cap, "BIO_new_mem_buf failed");
            goto done;
        }
        int loaded = 0;
        for (;;) {
            X509 *ca = PEM_read_bio_X509(bio, NULL, NULL, NULL);
            if (!ca) {
                break;
            }
            if (X509_STORE_add_cert(store, ca) == 1) {
                loaded++;
            }
            X509_free(ca);
        }
        BIO_free(bio);
        if (loaded == 0) {
            set_err(err_out, err_cap, "No valid CA certificates found in PEM buffer");
            goto done;
        }
    }

    sctx = X509_STORE_CTX_new();
    if (!sctx || X509_STORE_CTX_init(sctx, store, cert, NULL) != 1) {
        set_err(err_out, err_cap, "X509_STORE_CTX_init failed");
        goto done;
    }

    if (X509_verify_cert(sctx) != 1) {
        int verr = X509_STORE_CTX_get_error(sctx);
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap, "EK cert chain verification failed: %s",
                     X509_verify_cert_error_string(verr));
        }
        goto done;
    }

    rc = 0;

done:
    X509_STORE_CTX_free(sctx);
    X509_STORE_free(store);
    EVP_PKEY_free(ek_pkey);
    X509_free(cert);
    return rc;
}

struct parsed_tpms_attest {
    uint32_t magic;
    uint16_t type;
    uint16_t extra_data_len;
    const uint8_t *extra_data;
    uint64_t clock_val;
    uint32_t reset_count;
    uint32_t restart_count;
    uint8_t  safe;
    uint64_t firmware_version;
    uint16_t pcr_hash_alg;
    uint8_t  pcr_select_mask;
    uint16_t pcr_digest_len;
    const uint8_t *pcr_digest;
};

static bool parse_tpms_attest(const uint8_t *buf, size_t len, struct parsed_tpms_attest *out)
{
    memset(out, 0, sizeof(*out));
    size_t off = 0;

    if (len < 6) return false;
    out->magic = rd_be32(buf + off); off += 4;
    out->type  = rd_be16(buf + off); off += 2;
    if (out->magic != TPM2_GENERATED_VALUE || out->type != TPM2_ST_ATTEST_QUOTE) {
        return false;
    }

    if (off + 2 > len) return false;
    uint16_t qname_len = rd_be16(buf + off); off += 2;
    if (off + qname_len > len) return false;
    off += qname_len;

    if (off + 2 > len) return false;
    out->extra_data_len = rd_be16(buf + off); off += 2;
    if (off + out->extra_data_len > len) return false;
    out->extra_data = buf + off;
    off += out->extra_data_len;

    if (off + 17 + 8 > len) return false;
    out->clock_val     = rd_be64(buf + off); off += 8;
    out->reset_count   = rd_be32(buf + off); off += 4;
    out->restart_count = rd_be32(buf + off); off += 4;
    out->safe          = buf[off++];
    out->firmware_version = rd_be64(buf + off); off += 8;

    if (off + 4 > len) return false;
    uint32_t sel_count = rd_be32(buf + off); off += 4;
    if (sel_count != 1) return false;

    if (off + 3 > len) return false;
    uint16_t halg = rd_be16(buf + off); off += 2;
    uint8_t sz = buf[off++];
    if (sz == 0 || sz > 4 || off + sz > len) return false;
    out->pcr_hash_alg = halg;
    out->pcr_select_mask = buf[off];
    for (uint8_t b = 1; b < sz; b++) {
        if (buf[off + b] != 0) {
            return false; /* Reject quotes selecting PCRs >= 8 not carried in v1 bundle */
        }
    }
    off += sz;

    if (off + 2 > len) return false;
    out->pcr_digest_len = rd_be16(buf + off); off += 2;
    if (off + out->pcr_digest_len != len) return false;
    out->pcr_digest = buf + off;
    return true;
}

static bool verify_ecdsa_p256_sha256(const uint8_t ak_pub[65],
                                     const uint8_t *msg, size_t msg_len,
                                     const uint8_t sig_r[32], const uint8_t sig_s[32])
{
    if (ak_pub[0] != 0x04) {
        return false;
    }

    bool ok = false;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pkey = NULL;
    ECDSA_SIG *ecdsa = NULL;
    BIGNUM *r = NULL, *s = NULL;
    unsigned char *der_sig = NULL;
    EVP_MD_CTX *mctx = NULL;

    bld = OSSL_PARAM_BLD_new();
    if (!bld ||
        !OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) ||
        !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, ak_pub, 65)) {
        goto done;
    }
    params = OSSL_PARAM_BLD_to_param(bld);
    pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!params || !pctx ||
        EVP_PKEY_fromdata_init(pctx) <= 0 ||
        EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0 || !pkey) {
        goto done;
    }

    r = BN_bin2bn(sig_r, 32, NULL);
    s = BN_bin2bn(sig_s, 32, NULL);
    ecdsa = ECDSA_SIG_new();
    if (!r || !s || !ecdsa || ECDSA_SIG_set0(ecdsa, r, s) != 1) {
        BN_free(r);
        BN_free(s);
        goto done;
    }
    r = s = NULL; /* Owned by ecdsa */

    int der_len = i2d_ECDSA_SIG(ecdsa, &der_sig);
    if (der_len <= 0 || !der_sig) {
        goto done;
    }

    mctx = EVP_MD_CTX_new();
    if (!mctx ||
        EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1 ||
        EVP_DigestVerifyUpdate(mctx, msg, msg_len) != 1 ||
        EVP_DigestVerifyFinal(mctx, der_sig, (size_t)der_len) != 1) {
        goto done;
    }
    ok = true;

done:
    EVP_MD_CTX_free(mctx);
    OPENSSL_free(der_sig);
    ECDSA_SIG_free(ecdsa);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    return ok;
}

/* Match ASCII string against a UTF-16LE buffer of char_count UTF-16 units */
static bool utf16le_equals_ascii(const uint8_t *u16, size_t char_count, const char *ascii)
{
    size_t alen = strlen(ascii);
    if (char_count != alen) {
        return false;
    }
    for (size_t i = 0; i < alen; i++) {
        if (u16[i * 2] != (uint8_t)ascii[i] || u16[i * 2 + 1] != 0) {
            return false;
        }
    }
    return true;
}

/* EFI_GLOBAL_VARIABLE = 8be4df61-93ca-11d2-aa0d-00e098032b8c */
static const uint8_t EFI_GLOBAL_VAR_GUID[16] = {
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11,
    0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c
};

/* EFI_IMAGE_SECURITY_DATABASE_GUID = d719b2cb-3d3a-4596-a3bc-dad00e67656f */
static const uint8_t EFI_SECURITY_DB_GUID[16] = {
    0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45,
    0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f
};

static bool lsm_list_contains_exact(const char *val, size_t val_len, const char *target)
{
    size_t tlen = strlen(target);
    size_t i = 0;
    while (i < val_len) {
        size_t start = i;
        while (i < val_len && val[i] != ',') {
            i++;
        }
        size_t seg_len = i - start;
        if (seg_len == tlen && memcmp(val + start, target, tlen) == 0) {
            return true;
        }
        if (i < val_len && val[i] == ',') {
            i++;
        }
    }
    return false;
}

static void extract_tcg_event_claims(uint32_t pcr_idx, uint32_t ev_type,
                                     bool pcr7_separator_seen,
                                     const uint8_t *ev_data, uint32_t ev_sz,
                                     struct ogi_tcg_boot_claims *claims)
{
    if (!claims || !ev_data || ev_sz == 0 || pcr_idx >= SUD_QUOTE_MAX_PCRS) {
        return;
    }

    /*
     * UEFI_VARIABLE_DATA on PCR 7 BEFORE EV_SEPARATOR:
     *   GUID(16) + UnicodeNameLength(8) + VariableDataLength(8) + Name + Data
     */
    if (pcr_idx == 7 && !pcr7_separator_seen &&
        ev_type == EV_EFI_VARIABLE_DRIVER_CONFIG && ev_sz >= 32) {
        uint64_t name_chars = rd_le64(ev_data + 16);
        uint64_t data_len   = rd_le64(ev_data + 24);
        if (name_chars > 0 && name_chars <= 64 && data_len <= ev_sz) {
            size_t name_bytes = (size_t)name_chars * 2U;
            if (32U + name_bytes + (size_t)data_len <= ev_sz) {
                const uint8_t *guid  = ev_data;
                const uint8_t *uname = ev_data + 32;
                const uint8_t *vdata = uname + name_bytes;
                bool is_global = (memcmp(guid, EFI_GLOBAL_VAR_GUID, 16) == 0);
                bool is_secdb  = (memcmp(guid, EFI_SECURITY_DB_GUID, 16) == 0);
                if (is_global && utf16le_equals_ascii(uname, (size_t)name_chars, "SecureBoot") &&
                    data_len == 1) {
                    claims->secure_boot_seen = true;
                    claims->secure_boot_enabled = (vdata[0] == 1);
                } else if (is_global && utf16le_equals_ascii(uname, (size_t)name_chars, "PK") &&
                           data_len > 0) {
                    claims->has_pk = true;
                } else if (is_secdb && utf16le_equals_ascii(uname, (size_t)name_chars, "db") &&
                           data_len > 0) {
                    claims->has_db = true;
                } else if (is_secdb && utf16le_equals_ascii(uname, (size_t)name_chars, "dbx") &&
                           data_len > 0) {
                    claims->has_dbx = true;
                }
            }
        }
    }

    /*
     * Kernel command-line measurements (EV_IPL / EV_EVENT_TAG) on a quoted PCR (< 8).
     * Parse whitespace-delimited tokens using Linux's last-parameter-wins semantics
     * so `lockdown=integrity lockdown=none` or `lsm=notbpf` cannot spoof claims.
     */
    if ((ev_type == EV_IPL || ev_type == EV_EVENT_TAG) && ev_sz > 0) {
        char tmp[512];
        size_t copy_len = ev_sz < sizeof(tmp) - 1 ? ev_sz : sizeof(tmp) - 1;
        size_t out_i = 0;
        for (size_t i = 0; i < copy_len; i++) {
            unsigned char c = ev_data[i];
            if (c >= 0x20 && c <= 0x7e) {
                tmp[out_i++] = (char)c;
            } else if (c == '\0' && out_i > 0) {
                break;
            }
        }
        tmp[out_i] = '\0';

        bool looks_like_cmdline = false;
        bool lockdown_ok = false;
        bool iommu_strict = false;
        bool lsm_bpf = false;
        bool sig_enforce = false;

        size_t pos = 0;
        while (pos < out_i) {
            while (pos < out_i && (tmp[pos] == ' ' || tmp[pos] == '\t')) {
                pos++;
            }
            size_t start = pos;
            while (pos < out_i && tmp[pos] != ' ' && tmp[pos] != '\t') {
                pos++;
            }
            size_t tok_len = pos - start;
            if (tok_len == 0) {
                continue;
            }
            const char *tok = tmp + start;

            if (tok_len == 19 && memcmp(tok, "grub_kernel_cmdline", 19) == 0) {
                looks_like_cmdline = true;
            } else if (tok_len > 5 && memcmp(tok, "root=", 5) == 0) {
                looks_like_cmdline = true;
            } else if (tok_len > 9 && memcmp(tok, "lockdown=", 9) == 0) {
                looks_like_cmdline = true;
                size_t vlen = tok_len - 9;
                lockdown_ok = ((vlen == 9 && memcmp(tok + 9, "integrity", 9) == 0) ||
                               (vlen == 15 && memcmp(tok + 9, "confidentiality", 15) == 0));
            } else if (tok_len > 18 && memcmp(tok, "iommu.passthrough=", 18) == 0) {
                looks_like_cmdline = true;
                iommu_strict = (tok_len == 19 && tok[18] == '0');
            } else if (tok_len > 4 && memcmp(tok, "lsm=", 4) == 0) {
                looks_like_cmdline = true;
                lsm_bpf = lsm_list_contains_exact(tok + 4, tok_len - 4, "bpf");
            } else if (tok_len > 19 && memcmp(tok, "module.sig_enforce=", 19) == 0) {
                looks_like_cmdline = true;
                sig_enforce = (tok_len == 20 && (tok[19] == '1' || tok[19] == 'Y' || tok[19] == 'y'));
            } else if (tok_len == 18 && memcmp(tok, "module.sig_enforce", 18) == 0) {
                looks_like_cmdline = true;
                sig_enforce = true;
            }
        }

        if (looks_like_cmdline) {
            claims->cmdline_seen = true;
            snprintf(claims->cmdline, sizeof(claims->cmdline), "%.*s",
                     (int)(sizeof(claims->cmdline) - 1), tmp);
            claims->cmdline_lockdown     = lockdown_ok;
            claims->cmdline_iommu_strict = iommu_strict;
            claims->cmdline_lsm_bpf      = lsm_bpf;
            claims->cmdline_sig_enforce  = sig_enforce;
        }
    }
}

static bool sha256_matches_buf(EVP_MD_CTX *mctx, const uint8_t *data, size_t len,
                               const uint8_t expected_dig[32])
{
    uint8_t calc[32];
    unsigned int dlen = 0;
    if (EVP_DigestInit_ex(mctx, EVP_sha256(), NULL) != 1 ||
        (len > 0 && EVP_DigestUpdate(mctx, data, len) != 1) ||
        EVP_DigestFinal_ex(mctx, calc, &dlen) != 1 ||
        dlen != 32) {
        return false;
    }
    return CRYPTO_memcmp(calc, expected_dig, 32) == 0;
}

int ogi_replay_tcg_event_log_ex(const uint8_t *log, size_t log_len,
                                const uint8_t quoted_pcrs[SUD_QUOTE_MAX_PCRS][32],
                                uint8_t replayed_pcrs_out[SUD_QUOTE_MAX_PCRS][32],
                                uint32_t *entries_out,
                                bool *matches_out,
                                struct ogi_tcg_boot_claims *claims_out)
{
    if (!log || log_len < 32 || !replayed_pcrs_out || !entries_out || !matches_out) {
        return -1;
    }
    memset(replayed_pcrs_out, 0, SUD_QUOTE_MAX_PCRS * 32);
    *entries_out = 0;
    *matches_out = false;
    if (claims_out) {
        memset(claims_out, 0, sizeof(*claims_out));
    }

    uint32_t first_type = rd_le32(log + 4);
    uint32_t first_sz   = rd_le32(log + 28);
    if (first_type != EV_NO_ACTION || 32U + (size_t)first_sz > log_len) {
        return -1;
    }
    if (first_sz < 16 || memcmp(log + 32, "Spec ID Event03", 15) != 0) {
        return -1;
    }

    size_t off = 32U + (size_t)first_sz;
    uint32_t entries = 0;
    bool pcr7_separator_seen = false;

    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx) {
        return -1;
    }

    while (off < log_len) {
        if (off + 12 > log_len) {
            EVP_MD_CTX_free(mctx);
            return -1;
        }
        uint32_t pcr_idx   = rd_le32(log + off);     off += 4;
        uint32_t ev_type   = rd_le32(log + off);     off += 4;
        uint32_t dig_count = rd_le32(log + off);     off += 4;
        if (dig_count > 16) {
            EVP_MD_CTX_free(mctx);
            return -1;
        }

        const uint8_t *sha256_dig = NULL;
        for (uint32_t i = 0; i < dig_count; i++) {
            if (off + 2 > log_len) {
                EVP_MD_CTX_free(mctx);
                return -1;
            }
            uint16_t alg = rd_le16(log + off); off += 2;
            size_t dsz = tcg_digest_size(alg);
            if (dsz == 0 || off + dsz > log_len) {
                EVP_MD_CTX_free(mctx);
                return -1;
            }
            if (alg == TCG_ALG_SHA256) {
                sha256_dig = log + off;
            }
            off += dsz;
        }

        if (off + 4 > log_len) {
            EVP_MD_CTX_free(mctx);
            return -1;
        }
        uint32_t ev_sz = rd_le32(log + off); off += 4;
        if (off + ev_sz > log_len) {
            EVP_MD_CTX_free(mctx);
            return -1;
        }
        const uint8_t *ev_data = log + off;
        off += ev_sz;

        if (ev_type != EV_NO_ACTION && sha256_dig && pcr_idx < SUD_QUOTE_MAX_PCRS) {
            uint8_t next_pcr[32];
            unsigned int dlen = 0;
            if (EVP_DigestInit_ex(mctx, EVP_sha256(), NULL) != 1 ||
                EVP_DigestUpdate(mctx, replayed_pcrs_out[pcr_idx], 32) != 1 ||
                EVP_DigestUpdate(mctx, sha256_dig, 32) != 1 ||
                EVP_DigestFinal_ex(mctx, next_pcr, &dlen) != 1 ||
                dlen != 32) {
                EVP_MD_CTX_free(mctx);
                return -1;
            }
            memcpy(replayed_pcrs_out[pcr_idx], next_pcr, 32);

            if (pcr_idx == 7 && ev_type == EV_SEPARATOR) {
                pcr7_separator_seen = true;
            } else if (claims_out && sha256_matches_buf(mctx, ev_data, ev_sz, sha256_dig)) {
                /*
                 * Cryptographically bind claims: only extract semantic boot claims
                 * from quoted PCRs (< 8) whose raw ev_data hashes exactly to the
                 * SHA-256 digest extended into the replayed PCR register.
                 */
                extract_tcg_event_claims(pcr_idx, ev_type, pcr7_separator_seen,
                                         ev_data, ev_sz, claims_out);
            }
        }
        entries++;
    }

    EVP_MD_CTX_free(mctx);
    *entries_out = entries;
    if (quoted_pcrs) {
        *matches_out = (CRYPTO_memcmp(replayed_pcrs_out, quoted_pcrs, SUD_QUOTE_MAX_PCRS * 32) == 0);
        if (!*matches_out && claims_out) {
            /* Never leave unattested boot claims populated when replay != quoted PCRs */
            memset(claims_out, 0, sizeof(*claims_out));
        }
    }
    return 0;
}

int ogi_replay_tcg_event_log_sha256(const uint8_t *log, size_t log_len,
                                    const uint8_t quoted_pcrs[SUD_QUOTE_MAX_PCRS][32],
                                    uint8_t replayed_pcrs_out[SUD_QUOTE_MAX_PCRS][32],
                                    uint32_t *entries_out,
                                    bool *matches_out)
{
    return ogi_replay_tcg_event_log_ex(log, log_len, quoted_pcrs, replayed_pcrs_out,
                                       entries_out, matches_out, NULL);
}

int ogi_verify_quote_bundle(const uint8_t *buf, size_t len,
                            const uint8_t *expected_nonce,
                            bool require_tpm2,
                            struct ogi_verify_result *out)
{
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    if (!buf || len < sizeof(struct sud_tpm_quote_bundle)) {
        snprintf(out->error, sizeof(out->error), "Quote bundle too small (%zu bytes)", len);
        return -1;
    }

    struct sud_tpm_quote_bundle hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.magic != SUD_QUOTE_BUNDLE_MAGIC || hdr.version != SUD_QUOTE_BUNDLE_VERSION) {
        snprintf(out->error, sizeof(out->error), "Invalid quote bundle magic/version (0x%08x v%u)",
                 hdr.magic, hdr.version);
        return -1;
    }

    size_t expected_total = sizeof(hdr) + (size_t)hdr.ak_pub_len + (size_t)hdr.quoted_len +
                            (size_t)hdr.sig_r_len + (size_t)hdr.sig_s_len + (size_t)hdr.event_log_len;
    if (expected_total != len || hdr.event_log_len > SUD_QUOTE_MAX_EVENT_LOG) {
        snprintf(out->error, sizeof(out->error), "Truncated/malformed bundle (len=%zu expected=%zu)",
                 len, expected_total);
        return -1;
    }

    if (expected_nonce && CRYPTO_memcmp(hdr.nonce, expected_nonce, 32) != 0) {
        snprintf(out->error, sizeof(out->error), "Bundle header nonce does not match expected server nonce");
        return -1;
    }

    out->posture_mask = hdr.posture_mask;
    out->ebpf_active  = hdr.ebpf_active;
    out->pcr_mask     = hdr.pcr_mask;
    out->pcr_count    = hdr.pcr_count;
    out->claims_bound = (hdr.flags & SUD_QUOTE_FLAG_BOUND_CLAIMS) != 0;
    out->event_log_present = (hdr.event_log_len > 0);
    memcpy(out->pcr_values, hdr.pcr_values, sizeof(out->pcr_values));

    if ((hdr.flags & SUD_QUOTE_FLAG_TPM2_SIGNED) == 0) {
        if (require_tpm2) {
            snprintf(out->error, sizeof(out->error), "Bundle is unsigned software fallback (no TPM2_Quote)");
            return -1;
        }
        out->valid = true;
        return 0;
    }

    if (hdr.ak_pub_len != 65 || hdr.sig_r_len != 32 || hdr.sig_s_len != 32 ||
        hdr.quoted_len < 32 || hdr.hash_alg != SUD_TPM_ALG_SHA256 ||
        hdr.sig_alg != SUD_TPM_ALG_ECDSA || hdr.curve_id != SUD_TPM_ECC_NIST_P256 ||
        hdr.pcr_count == 0 || hdr.pcr_count > SUD_QUOTE_MAX_PCRS) {
        snprintf(out->error, sizeof(out->error), "Unsupported or malformed TPM2_Quote algorithms/sizes");
        return -1;
    }

    size_t off = sizeof(hdr);
    const uint8_t *ak_pub    = buf + off; off += hdr.ak_pub_len;
    const uint8_t *quoted    = buf + off; off += hdr.quoted_len;
    const uint8_t *sig_r     = buf + off; off += hdr.sig_r_len;
    const uint8_t *sig_s     = buf + off; off += hdr.sig_s_len;
    const uint8_t *event_log = buf + off;

    memcpy(out->ak_pub, ak_pub, 65);

    struct parsed_tpms_attest att;
    if (!parse_tpms_attest(quoted, hdr.quoted_len, &att)) {
        snprintf(out->error, sizeof(out->error), "Failed to parse TPM 2.0 TPMS_ATTEST structure");
        return -1;
    }

    const uint8_t *want_nonce = expected_nonce ? expected_nonce : hdr.nonce;
    uint8_t expected_extra[32];
    if (out->claims_bound) {
        if (!ogi_compute_bound_qualifying_data(want_nonce, hdr.posture_mask,
                                               hdr.ebpf_active, expected_extra)) {
            snprintf(out->error, sizeof(out->error), "SHA-256 bound qualifyingData computation failed");
            return -1;
        }
    } else {
        memcpy(expected_extra, want_nonce, 32);
    }

    if (att.extra_data_len != 32 || CRYPTO_memcmp(att.extra_data, expected_extra, 32) != 0) {
        snprintf(out->error, sizeof(out->error),
                 out->claims_bound
                     ? "TPMS_ATTEST.extraData bound claims mismatch (tampered nonce/posture/ebpf)"
                     : "TPMS_ATTEST.extraData does not match server nonce");
        return -1;
    }

    if (att.pcr_hash_alg != SUD_TPM_ALG_SHA256 || att.pcr_digest_len != 32) {
        snprintf(out->error, sizeof(out->error), "Unexpected TPMS_ATTEST PCR hash algorithm");
        return -1;
    }

    /* Recompute SHA-256(concat(selected PCRs)) and enforce header/signed PCR parity */
    uint8_t calc_pcr_digest[32];
    unsigned int dlen = 0;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx || EVP_DigestInit_ex(mctx, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(mctx);
        snprintf(out->error, sizeof(out->error), "OpenSSL SHA-256 init failed");
        return -1;
    }
    int matched_pcrs = 0;
    for (int p = 0; p < (int)SUD_QUOTE_MAX_PCRS; p++) {
        if (att.pcr_select_mask & (1U << p)) {
            EVP_DigestUpdate(mctx, hdr.pcr_values[p], 32);
            matched_pcrs++;
        } else {
            /* Never expose unsigned/unquoted header PCR bytes to callers */
            memset(out->pcr_values[p], 0, 32);
        }
    }
    bool dig_ok = (EVP_DigestFinal_ex(mctx, calc_pcr_digest, &dlen) == 1 && dlen == 32);
    EVP_MD_CTX_free(mctx);
    if (!dig_ok || matched_pcrs == 0 ||
        att.pcr_select_mask != hdr.pcr_mask ||
        (uint16_t)matched_pcrs != hdr.pcr_count ||
        CRYPTO_memcmp(calc_pcr_digest, att.pcr_digest, 32) != 0) {
        snprintf(out->error, sizeof(out->error),
                 "Recomputed PCR digest or PCR selection mask does not match TPMS_ATTEST");
        return -1;
    }

    if (!verify_ecdsa_p256_sha256(ak_pub, quoted, hdr.quoted_len, sig_r, sig_s)) {
        snprintf(out->error, sizeof(out->error), "ECDSA-P256-SHA256 signature verification FAILED");
        return -1;
    }

    out->tpm2_signed      = true;
    out->pcr_mask         = att.pcr_select_mask;
    out->pcr_count        = (uint16_t)matched_pcrs;
    out->tpm_clock        = att.clock_val;
    out->reset_count      = att.reset_count;
    out->restart_count    = att.restart_count;
    out->safe             = att.safe;
    out->firmware_version = (uint32_t)att.firmware_version;
    memcpy(out->pcr_digest, calc_pcr_digest, 32);

    {
        unsigned int alen = 0;
        EVP_MD_CTX *actx = EVP_MD_CTX_new();
        if (actx) {
            if (EVP_DigestInit_ex(actx, EVP_sha256(), NULL) == 1 &&
                EVP_DigestUpdate(actx, ak_pub, 65) == 1) {
                (void)EVP_DigestFinal_ex(actx, out->ak_sha256, &alen);
            }
            EVP_MD_CTX_free(actx);
        }
    }

    if (hdr.event_log_len > 0 &&
        att.pcr_select_mask == ((1U << SUD_QUOTE_MAX_PCRS) - 1U)) {
        uint8_t replayed[SUD_QUOTE_MAX_PCRS][32];
        uint32_t entries = 0;
        bool matches = false;
        if (ogi_replay_tcg_event_log_ex(event_log, hdr.event_log_len,
                                        out->pcr_values, replayed,
                                        &entries, &matches, &out->boot_claims) == 0) {
            out->event_log_replayed = true;
            out->event_log_entries = entries;
            out->event_log_matches_pcrs = matches;
        }
    }

    out->valid = true;
    return 0;
}
