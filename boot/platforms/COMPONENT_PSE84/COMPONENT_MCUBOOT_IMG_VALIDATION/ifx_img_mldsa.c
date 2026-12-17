/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (c) 2026, Cypress Semiconductor Corporation (an Infineon company)
 *
 * Unified ML-DSA signature verification for MCUboot bootloader.
 * Supports ML-DSA-87, ML-DSA-65 and ML-DSA-44 via a single parameterized
 * implementation. Verification is performed locally in the bootloader using
 * the linked WolfCrypt library (ifx-wolfcrypto), independent of the SE RT
 * Services PQC path.
 *
 * Flow:
 * 1. Image hash (SHA-256/384/512) is extracted from the PSA hash operation
 * 2. ML-DSA public key is imported into a local WolfCrypt key
 * 3. Signature is verified with wc_dilithium_verify_ctx_hash() (HashML-DSA),
 *    or with wc_dilithium_verify_ctx_msg() over the image hash as the
 *    message (Pure ML-DSA, MCUBOOT_MLDSA_PURE)
 * 4. WolfCrypt key is released after use
 */

#include "mcuboot_config.h"

#if defined(MCUBOOT_SIGN_MLDSA87) || defined(MCUBOOT_SIGN_MLDSA65) || defined(MCUBOOT_SIGN_MLDSA44)

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "flash_map_backend.h"
#include "image.h"
#include "ifx_img_validate.h"
#include "bootutil_log.h"
#include "sign_key.h"

/* WolfCrypt ML-DSA (Dilithium) direct verification. The bootloader links
 * WolfCrypt with full ML-DSA level and SHA-256/384/512 support. */
#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/dilithium.h"
#include "wolfssl/wolfcrypt/hash.h"

/* WolfCrypt hash algorithm for HashML-DSA verify — must match image hash */
#ifndef MCUBOOT_MLDSA_HASH_ALG_ID
#define MCUBOOT_MLDSA_HASH_ALG_ID  256
#endif

#if (MCUBOOT_MLDSA_HASH_ALG_ID == 384)
#define MLDSA_WC_HASH_TYPE   WC_HASH_TYPE_SHA384
#define MLDSA_HASH_NAME      "SHA-384"
#elif (MCUBOOT_MLDSA_HASH_ALG_ID == 512)
#define MLDSA_WC_HASH_TYPE   WC_HASH_TYPE_SHA512
#define MLDSA_HASH_NAME      "SHA-512"
#else
#define MLDSA_WC_HASH_TYPE   WC_HASH_TYPE_SHA256
#define MLDSA_HASH_NAME      "SHA-256"
#endif

/* ML-DSA parameters per security level (FIPS 204) */
typedef struct {
    uint16_t pub_key_size;  /* Public key size in bytes */
    uint16_t key_bits;      /* Security level selector (128/192/256 -> ML-DSA-44/65/87) */
    const unsigned char *pub_key;
    const unsigned int *pub_key_len;
    const char *name;
} mldsa_params_t;

/*
 * Per-level externals and parameter tables.
 * Only the enabled variant(s) are compiled in.
 */
#ifdef MCUBOOT_SIGN_MLDSA87
extern const unsigned char mldsa87_pub_key[];
extern const unsigned int mldsa87_pub_key_len;

static const mldsa_params_t mldsa87_params = {
    .pub_key_size = 2592u,
    .key_bits     = 256u,
    .pub_key      = mldsa87_pub_key,
    .pub_key_len  = &mldsa87_pub_key_len,
    .name         = "ML-DSA-87"
};
#endif /* MCUBOOT_SIGN_MLDSA87 */

#ifdef MCUBOOT_SIGN_MLDSA65
extern const unsigned char mldsa65_pub_key[];
extern const unsigned int mldsa65_pub_key_len;

static const mldsa_params_t mldsa65_params = {
    .pub_key_size = 1952u,
    .key_bits     = 192u,
    .pub_key      = mldsa65_pub_key,
    .pub_key_len  = &mldsa65_pub_key_len,
    .name         = "ML-DSA-65"
};
#endif /* MCUBOOT_SIGN_MLDSA65 */

#ifdef MCUBOOT_SIGN_MLDSA44
extern const unsigned char mldsa44_pub_key[];
extern const unsigned int mldsa44_pub_key_len;

static const mldsa_params_t mldsa44_params = {
    .pub_key_size = 1312u,
    .key_bits     = 128u,
    .pub_key      = mldsa44_pub_key,
    .pub_key_len  = &mldsa44_pub_key_len,
    .name         = "ML-DSA-44"
};
#endif /* MCUBOOT_SIGN_MLDSA44 */

/**
 * Internal: Verifies an ML-DSA signature over a pre-computed image hash.
 *
 * @param params      ML-DSA level parameters (key size, key_bits, key data).
 * @param hash_op     Active PSA hash operation with calculated digest
 *                    (deactivated on exit via psa_hash_finish).
 * @param sig         ML-DSA signature bytes.
 * @param slen        Signature length in bytes.
 *
 * @return            FIH_SUCCESS on success; FIH_FAILURE on failure.
 */
static fih_int
bootutil_mldsa_verify_sig_impl(const mldsa_params_t *params,
                               psa_hash_operation_t *hash_op,
                               const uint8_t *sig, size_t slen)
{
    fih_int fih_rc = FIH_FAILURE;
    psa_status_t psa_status = PSA_ERROR_GENERIC_ERROR;

    uint8_t hash[PSA_HASH_MAX_SIZE];
    size_t hash_length = 0u;

    /* Static context avoids heap allocation in the bootloader */
    static dilithium_key mldsa_key;
    volatile int wc_ret = -1;
    volatile int verify_res = -1;
    byte wc_level;
    bool key_inited = false;

    /* Parameter validation */
    if (sig == NULL || slen == 0u || hash_op == NULL || params == NULL) {
        FIH_RET(FIH_FAILURE);
    }

    /* Validate embedded key presence */
    if (*(params->pub_key_len) == 0u) {
        BOOT_LOG_ERR("%s: No public key embedded in bootloader", params->name);
        FIH_RET(FIH_FAILURE);
    }

    /* Validate key size */
    if (*(params->pub_key_len) != params->pub_key_size) {
        BOOT_LOG_ERR("%s: Invalid public key size %u (expected %u)",
                     params->name, *(params->pub_key_len),
                     (unsigned)params->pub_key_size);
        FIH_RET(FIH_FAILURE);
    }

    /* Map ML-DSA security level (key_bits) to WolfCrypt level */
    switch (params->key_bits) {
        case 128u: wc_level = WC_ML_DSA_44; break;
        case 192u: wc_level = WC_ML_DSA_65; break;
        case 256u: wc_level = WC_ML_DSA_87; break;
        default:
            BOOT_LOG_ERR("%s: Unsupported key_bits %u",
                         params->name, (unsigned)params->key_bits);
            FIH_RET(FIH_FAILURE);
    }

    /* Step 1: Extract image hash from PSA hash operation */
    psa_status = psa_hash_finish(hash_op, hash, sizeof(hash), &hash_length);

    if (PSA_SUCCESS != psa_status) {
        BOOT_LOG_ERR("%s: psa_hash_finish failed: %d", params->name, (int)psa_status);
        FIH_RET(FIH_FAILURE);
    }

    if (hash_length == 0u || hash_length > sizeof(hash)) {
        BOOT_LOG_ERR("%s: Unexpected hash length %u",
                     params->name, (unsigned)hash_length);
        goto cleanup;
    }

    /* Step 2: Initialize WolfCrypt ML-DSA key and import the public key */
    wc_ret = wc_dilithium_init(&mldsa_key);
    if (wc_ret != 0) {
        BOOT_LOG_ERR("%s: wc_dilithium_init failed (%d)", params->name, wc_ret);
        goto cleanup;
    }
    key_inited = true;

    wc_ret = wc_dilithium_set_level(&mldsa_key, wc_level);
    if (wc_ret != 0) {
        BOOT_LOG_ERR("%s: wc_dilithium_set_level failed (%d)", params->name, wc_ret);
        goto cleanup;
    }

    wc_ret = wc_dilithium_import_public(params->pub_key,
                                        (word32)*(params->pub_key_len), &mldsa_key);
    if (wc_ret != 0) {
        BOOT_LOG_ERR("%s: public key import failed (%d)", params->name, wc_ret);
        goto cleanup;
    }

    /* Step 3: Verify signature over the pre-computed image hash */
#if defined(MCUBOOT_MLDSA_PURE)
    BOOT_LOG_DBG("%s verifying (Pure, " MLDSA_HASH_NAME " image digest): sig_len=%u, hash_len=%u",
                 params->name, (unsigned)slen, (unsigned)hash_length);

    wc_ret = wc_dilithium_verify_ctx_msg(sig, (word32)slen,
                                         NULL, 0,
                                         hash, (word32)hash_length,
                                         (int *)&verify_res, &mldsa_key);
#else
    BOOT_LOG_DBG("%s verifying (" MLDSA_HASH_NAME "): sig_len=%u, hash_len=%u",
                 params->name, (unsigned)slen, (unsigned)hash_length);

    wc_ret = wc_dilithium_verify_ctx_hash(sig, (word32)slen,
                                          NULL, 0,
                                          MLDSA_WC_HASH_TYPE,
                                          hash, (word32)hash_length,
                                          (int *)&verify_res, &mldsa_key);
#endif

    if ((wc_ret == 0) && (verify_res == 1)) {
        fih_rc = FIH_SUCCESS;
    } else {
        BOOT_LOG_ERR("%s verification: FAILED (ret=%d, res=%d)",
                     params->name, wc_ret, verify_res);
        fih_rc = FIH_FAILURE;
    }

cleanup:
    /* Step 4: Release WolfCrypt key and clear sensitive data */
    if (key_inited) {
        wc_dilithium_free(&mldsa_key);
    }
    if (hash_length > 0u) {
        (void)memset(hash, 0, hash_length);
    }

    FIH_RET(fih_rc);
}

/*
 * Public wrapper functions — one per ML-DSA level.
 * Each simply delegates to the shared implementation with the
 * appropriate parameter table.
 */

#ifdef MCUBOOT_SIGN_MLDSA87
fih_int
bootutil_mldsa87_verify_sig(psa_hash_operation_t *hash_op,
                            const uint8_t *sig, size_t slen)
{
    fih_int fih_rc = FIH_FAILURE;
    FIH_CALL(bootutil_mldsa_verify_sig_impl, fih_rc,
             &mldsa87_params, hash_op, sig, slen);
    FIH_RET(fih_rc);
}
#endif /* MCUBOOT_SIGN_MLDSA87 */

#ifdef MCUBOOT_SIGN_MLDSA65
fih_int
bootutil_mldsa65_verify_sig(psa_hash_operation_t *hash_op,
                            const uint8_t *sig, size_t slen)
{
    fih_int fih_rc = FIH_FAILURE;
    FIH_CALL(bootutil_mldsa_verify_sig_impl, fih_rc,
             &mldsa65_params, hash_op, sig, slen);
    FIH_RET(fih_rc);
}
#endif /* MCUBOOT_SIGN_MLDSA65 */

#ifdef MCUBOOT_SIGN_MLDSA44
fih_int
bootutil_mldsa44_verify_sig(psa_hash_operation_t *hash_op,
                            const uint8_t *sig, size_t slen)
{
    fih_int fih_rc = FIH_FAILURE;
    FIH_CALL(bootutil_mldsa_verify_sig_impl, fih_rc,
             &mldsa44_params, hash_op, sig, slen);
    FIH_RET(fih_rc);
}
#endif /* MCUBOOT_SIGN_MLDSA44 */

#endif /* defined(MCUBOOT_SIGN_MLDSA87) || defined(MCUBOOT_SIGN_MLDSA65) || defined(MCUBOOT_SIGN_MLDSA44) */
