#ifndef GALAXY_RC4_E5OSH6YQHBIGAWH4IEQWICL5_H
#define GALAXY_RC4_E5OSH6YQHBIGAWH4IEQWICL5_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "macro.h"

#ifdef __cplusplus
extern "C" {
#endif

#define RC4_MAX 256u

// Sets up the permutation of the key in out: RC4_MAX bytes. inSize must not be zero.
int32_t RC4$$$Init(void *outSBox, const void *inKey, size_t inKeySize);

// Encrypts, or decrypts, inSize bytes of in into out with the permutation inInout, which advances
// with every byte: the same permutation continues the stream. out and in may be the same buffer.
int32_t RC4$$$Crypto(void *out, const void *in, size_t inSize, void *inOutSBox);

// The stream of the key applied to inSize bytes of in.
int32_t rc4(void *out, const void *in, size_t inSize, const void *inKey, size_t inKeySize);

#ifdef __cplusplus
}
#endif

#if defined(CCL_IMPLEMENTATION)

int32_t RC4$$$Init(void *outSBox, const void *inKey, const size_t inKeySize) {
    if (NULL == outSBox || NULL == inKey || 0 == inKeySize) {
        return CCL_ERROR_ARGUMENT;
    }
    uint8_t *box = (uint8_t *) outSBox;
    const uint8_t *key = (const uint8_t *) inKey;
    for (uint32_t i = 0; i < RC4_MAX; i++) {
        box[i] = (uint8_t) i;
    }
    uint32_t j = 0;
    for (uint32_t i = 0; i < RC4_MAX; i++) {
        j = (j + key[i % inKeySize] + box[i]) % RC4_MAX;
        const uint8_t swap = box[i];
        box[i] = box[j];
        box[j] = swap;
    }
    return CCL_OK;
}

int32_t RC4$$$Crypto(void *out, const void *in, const size_t inSize, void *inOutSBox) {
    if (NULL == inOutSBox || NULL == in || 0 == inSize || NULL == out) {
        return CCL_ERROR_ARGUMENT;
    }
    uint8_t *box = (uint8_t *) inOutSBox;
    const uint8_t *source = (const uint8_t *) in;
    uint8_t *target = (uint8_t *) out;
    uint32_t i = 0;
    uint32_t j = 0;
    for (size_t k = 0; k < inSize; k++) {
        i = (i + 1) % RC4_MAX;
        j = (j + box[i]) % RC4_MAX;
        const uint8_t swap = box[i];
        box[i] = box[j];
        box[j] = swap;
        target[k] = (uint8_t) (source[k] ^ box[(box[i] + box[j]) % RC4_MAX]);
    }
    return CCL_OK;
}

int32_t rc4(void *out, const void *in, const size_t inSize, const void *inKey, const size_t inKeySize) {
    uint8_t box[RC4_MAX];
    int32_t retCode = RC4$$$Init(box, inKey, inKeySize);
    if (CCL_OK != retCode) {
        return retCode;
    }
    retCode = RC4$$$Crypto(out, in, inSize, box);
    memset(box, 0, sizeof(box));
    return retCode;
}

#endif //defined(CCL_IMPLEMENTATION)

#endif //GALAXY_RC4_H
