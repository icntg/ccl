///https://github.com/mygityf/cipher/blob/master/cipher/sha256.c

#ifndef _CIPHER_HMAC_ALL_NADEP5YSUHVMJ2Z7TUM57YN4_H
#define _CIPHER_HMAC_ALL_NADEP5YSUHVMJ2Z7TUM57YN4_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "macro.h"
#include "sha256.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HMAC256_BLOCK_SIZE 64

typedef struct {
    SHA256_Context shaContext;
    uint8_t k_o_pad[HMAC256_BLOCK_SIZE]; /* outer padding - key XORd with opad */
} HMAC256_Context;

// Starts the HMAC of a message with the key. inSize must not be zero: a key that is longer than
// HMAC256_BLOCK_SIZE is replaced by its digest, as RFC 2104 says.
int32_t HMAC256$$$Init(HMAC256_Context *out, const void *in, size_t inSize);

// Feeds inSize bytes of in to the HMAC. inSize must not be zero.
int32_t HMAC256$$$Update(HMAC256_Context *inOut, const void *in, size_t inSize);

// Writes the HMAC of everything that was fed to inOut, then wipes the key that inOut held:
// call HMAC256$$$Init again before the next message.
int32_t HMAC256$$$Final(uint8_t out[SHA256_DIGEST_SIZE], HMAC256_Context *inOut);

// The HMAC of inSize bytes of in under inKey.
int32_t hmac256(uint8_t out[SHA256_DIGEST_SIZE], const void *in, size_t inSize, const void *inKey,
                size_t inKeySize);

#ifdef __cplusplus
}
#endif

#if defined(CCL_IMPLEMENTATION)

int32_t HMAC256$$$Init(HMAC256_Context *out, const void *in, const size_t inSize) {
    if (NULL == out || NULL == in || 0 == inSize) {
        return CCL_ERROR_ARGUMENT;
    }
    int32_t retCode = CCL_OK;
    const uint8_t *key = (const uint8_t *) in;
    size_t keySize = inSize;
    uint8_t k_i_pad[HMAC256_BLOCK_SIZE];
    uint8_t hashed[SHA256_DIGEST_SIZE];
    memset(k_i_pad, 0, sizeof(k_i_pad));
    memset(hashed, 0, sizeof(hashed));

    if (inSize > HMAC256_BLOCK_SIZE) {
        retCode = sha256(hashed, in, inSize);
        if (CCL_OK != retCode) {
            goto __ERROR__;
        }
        key = hashed;
        keySize = sizeof(hashed);
    }
    for (size_t i = 0; i < keySize; i++) {
        k_i_pad[i] = (uint8_t) (key[i] ^ 0x36u);
        out->k_o_pad[i] = (uint8_t) (key[i] ^ 0x5cu);
    }
    for (size_t i = keySize; i < HMAC256_BLOCK_SIZE; i++) {
        k_i_pad[i] = 0x36u;
        out->k_o_pad[i] = 0x5cu;
    }
    retCode = SHA256$$$Init(&out->shaContext);
    if (CCL_OK != retCode) {
        goto __ERROR__;
    }
    retCode = SHA256$$$Update(&out->shaContext, k_i_pad, sizeof(k_i_pad));
    if (CCL_OK != retCode) {
        goto __ERROR__;
    }
    goto __FREE__;
__ERROR__:
    PASS;
__FREE__:
    memset(k_i_pad, 0, sizeof(k_i_pad));
    memset(hashed, 0, sizeof(hashed));
    return retCode;
}

int32_t HMAC256$$$Update(HMAC256_Context *inOut, const void *in, const size_t inSize) {
    if (NULL == inOut || NULL == in || 0 == inSize) {
        return CCL_ERROR_ARGUMENT;
    }
    return SHA256$$$Update(&inOut->shaContext, in, inSize);
}

int32_t HMAC256$$$Final(uint8_t out[SHA256_DIGEST_SIZE], HMAC256_Context *inOut) {
    if (NULL == inOut || NULL == out) {
        return CCL_ERROR_ARGUMENT;
    }
    int32_t retCode = SHA256$$$Final(out, &inOut->shaContext);
    if (CCL_OK != retCode) {
        return retCode;
    }
    // The inner digest, under the outer padding, gives the HMAC.
    retCode = SHA256$$$Update(&inOut->shaContext, inOut->k_o_pad, sizeof(inOut->k_o_pad));
    if (CCL_OK != retCode) {
        return retCode;
    }
    retCode = SHA256$$$Update(&inOut->shaContext, out, SHA256_DIGEST_SIZE);
    if (CCL_OK != retCode) {
        return retCode;
    }
    return SHA256$$$Final(out, &inOut->shaContext);
}

int32_t hmac256(uint8_t out[SHA256_DIGEST_SIZE], const void *in, const size_t inSize, const void *inKey,
                const size_t inKeySize) {
    HMAC256_Context ctx;
    int32_t retCode = HMAC256$$$Init(&ctx, inKey, inKeySize);
    if (CCL_OK != retCode) {
        return retCode;
    }
    retCode = HMAC256$$$Update(&ctx, in, inSize);
    if (CCL_OK != retCode) {
        return retCode;
    }
    retCode = HMAC256$$$Final(out, &ctx);
    memset(&ctx, 0, sizeof(ctx));
    return retCode;
}

#endif //defined(CCL_IMPLEMENTATION)

#endif //_CIPHER_HMAC_ALL_NADEP5YSUHVMJ2Z7TUM57YN4_H
