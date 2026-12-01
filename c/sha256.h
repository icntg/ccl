///https://github.com/mygityf/cipher/blob/master/cipher/sha256.c

#ifndef _CIPHER_SHA256_YMZAXRXXWWRKNEBXSYDPP4W5_H
#define _CIPHER_SHA256_YMZAXRXXWWRKNEBXSYDPP4W5_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "macro.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SHA256_DIGEST_SIZE 32u

typedef struct {
    uint32_t h[8];
    uint8_t block[64];
    int blk_used;
    uint32_t len_hi, len_lo;
} SHA256_Context;

// Resets out to the state of the hash of an empty message.
int32_t SHA256$$$Init(SHA256_Context *out);

// Feeds inSize bytes of in to the hash. inSize must not be zero.
int32_t SHA256$$$Update(SHA256_Context *inOut, const void *in, size_t inSize);

// Writes the digest of everything that was fed to inOut, then resets inOut for a new message.
int32_t SHA256$$$Final(uint8_t out[SHA256_DIGEST_SIZE], SHA256_Context *inOut);

// The digest of inSize bytes of in.
int32_t sha256(uint8_t out[SHA256_DIGEST_SIZE], const void *in, size_t inSize);

#ifdef __cplusplus
}
#endif

#if defined(CCL_IMPLEMENTATION)

/* Core SHA-256 algorithm: processes 16-word blocks into a message digest. */
#define SHA256_BLOCK_SIZE 64

#define SHA256_ROR(x, y) ( ((x) << (32 - (y))) | (((uint32_t)(x)) >> (y)) )
#define SHA256_SHR(x, y) ( (((uint32_t)(x)) >> (y)) )
#define SHA256_CH(x, y, z) ( ((x) & (y)) ^ (~(x) & (z)) )
#define SHA256_MAJ(x, y, z) ( ((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)) )
#define SHA256_BIGSIGMA0(x) ( SHA256_ROR((x),2) ^ SHA256_ROR((x),13) ^ SHA256_ROR((x),22) )
#define SHA256_BIGSIGMA1(x) ( SHA256_ROR((x),6) ^ SHA256_ROR((x),11) ^ SHA256_ROR((x),25) )
#define SHA256_SMALLSIGMA0(x) ( SHA256_ROR((x),7) ^ SHA256_ROR((x),18) ^ SHA256_SHR((x),3) )
#define SHA256_SMALLSIGMA1(x) ( SHA256_ROR((x),17) ^ SHA256_ROR((x),19) ^ SHA256_SHR((x),10) )

static void SHA256_Core_Init(SHA256_Context *s) {
    s->h[0] = 0x6a09e667;
    s->h[1] = 0xbb67ae85;
    s->h[2] = 0x3c6ef372;
    s->h[3] = 0xa54ff53a;
    s->h[4] = 0x510e527f;
    s->h[5] = 0x9b05688c;
    s->h[6] = 0x1f83d9ab;
    s->h[7] = 0x5be0cd19;
}

static void SHA256_Block(SHA256_Context *s, const uint32_t *block) {
    static const uint32_t k[] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };
    uint32_t w[SHA256_BLOCK_SIZE];
    uint32_t a, b, c, d, e, f, g, h;
    int t;

    for (t = 0; t < 16; t++)
        w[t] = block[t];
    for (t = 16; t < 64; t++)
        w[t] = SHA256_SMALLSIGMA1(w[t - 2]) + w[t - 7] + SHA256_SMALLSIGMA0(w[t - 15]) + w[t - 16];

    a = s->h[0];
    b = s->h[1];
    c = s->h[2];
    d = s->h[3];
    e = s->h[4];
    f = s->h[5];
    g = s->h[6];
    h = s->h[7];

    for (t = 0; t < 64; t += 8) {
        uint32_t t1, t2;

#define SHA256_ROUND(j, a, b, c, d, e, f, g, h) \
        t1 = h + SHA256_BIGSIGMA1(e) + SHA256_CH(e,f,g) + k[j] + w[j]; \
        t2 = SHA256_BIGSIGMA0(a) + SHA256_MAJ(a,b,c); \
        d = d + t1; h = t1 + t2;

        SHA256_ROUND(t + 0, a, b, c, d, e, f, g, h);
        SHA256_ROUND(t + 1, h, a, b, c, d, e, f, g);
        SHA256_ROUND(t + 2, g, h, a, b, c, d, e, f);
        SHA256_ROUND(t + 3, f, g, h, a, b, c, d, e);
        SHA256_ROUND(t + 4, e, f, g, h, a, b, c, d);
        SHA256_ROUND(t + 5, d, e, f, g, h, a, b, c);
        SHA256_ROUND(t + 6, c, d, e, f, g, h, a, b);
        SHA256_ROUND(t + 7, b, c, d, e, f, g, h, a);
    }

    s->h[0] += a;
    s->h[1] += b;
    s->h[2] += c;
    s->h[3] += d;
    s->h[4] += e;
    s->h[5] += f;
    s->h[6] += g;
    s->h[7] += h;
}

/* Outer SHA-256 algorithm: takes an arbitrary length byte string,
 * converts it into 16-word blocks with the prescribed padding at
 * the end, and passes those blocks to the core SHA-256 algorithm.
 */
int32_t SHA256$$$Init(SHA256_Context *out) {
    if (NULL == out) {
        return CCL_ERROR_ARGUMENT;
    }
    SHA256_Core_Init(out);
    out->blk_used = 0;
    out->len_hi = out->len_lo = 0;
    return CCL_OK;
}

int32_t SHA256$$$Update(SHA256_Context *inOut, const void *in, const size_t inSize) {
    if (NULL == inOut || NULL == in || 0 == inSize) {
        return CCL_ERROR_ARGUMENT;
    }
    uint8_t *q = (uint8_t *) in;
    size_t size = inSize;
    uint32_t wordblock[16];
    uint32_t lenw = (uint32_t) inSize;
    int i;

    // Update the length field.
    inOut->len_lo += lenw;
    inOut->len_hi += (inOut->len_lo < lenw);

    if (inOut->blk_used && inOut->blk_used + size < SHA256_BLOCK_SIZE) {
        // Trivial case: just add to the block.
        memcpy(inOut->block + inOut->blk_used, q, size);
        inOut->blk_used += (int) size;
    } else {
        // We must complete and process at least one block.
        while (inOut->blk_used + size >= SHA256_BLOCK_SIZE) {
            memcpy(inOut->block + inOut->blk_used, q, SHA256_BLOCK_SIZE - inOut->blk_used);
            q += SHA256_BLOCK_SIZE - inOut->blk_used;
            size -= SHA256_BLOCK_SIZE - inOut->blk_used;
            // Now process the block. Gather bytes big-endian into words
            for (i = 0; i < 16; i++) {
                wordblock[i] =
                    (((uint32_t) inOut->block[i * 4 + 0]) << 24u) |
                    (((uint32_t) inOut->block[i * 4 + 1]) << 16u) |
                    (((uint32_t) inOut->block[i * 4 + 2]) << 8u) |
                    (((uint32_t) inOut->block[i * 4 + 3]) << 0u);
            }
            SHA256_Block(inOut, wordblock);
            inOut->blk_used = 0;
        }
        memcpy(inOut->block, q, size);
        inOut->blk_used = (int) size;
    }
    return CCL_OK;
}

int32_t SHA256$$$Final(uint8_t out[SHA256_DIGEST_SIZE], SHA256_Context *inOut) {
    if (NULL == inOut || NULL == out) {
        return CCL_ERROR_ARGUMENT;
    }
    int i;
    uint8_t c[SHA256_BLOCK_SIZE];
    uint32_t len_hi, len_lo;

    len_hi = (inOut->len_hi << 3u) | (inOut->len_lo >> (32u - 3u));
    len_lo = (inOut->len_lo << 3u);

    // The first bit of the padding is one; the rest is zero, up to the length of the message.
    memset(c, 0, sizeof(c));
    c[0] = 0x80;
    SHA256$$$Update(inOut, c, inOut->blk_used >= 56 ? 120 - inOut->blk_used : 56 - inOut->blk_used);

    c[0] = (uint8_t) ((len_hi >> 24u) & 0xFFu);
    c[1] = (uint8_t) ((len_hi >> 16u) & 0xFFu);
    c[2] = (uint8_t) ((len_hi >> 8u) & 0xFFu);
    c[3] = (uint8_t) ((len_hi >> 0u) & 0xFFu);
    c[4] = (uint8_t) ((len_lo >> 24u) & 0xFFu);
    c[5] = (uint8_t) ((len_lo >> 16u) & 0xFFu);
    c[6] = (uint8_t) ((len_lo >> 8u) & 0xFFu);
    c[7] = (uint8_t) ((len_lo >> 0u) & 0xFFu);

    SHA256$$$Update(inOut, c, 8);

    // SHA uses big endian byte ordering.
    for (i = 0; i < 8; i++) {
        out[i * 4 + 0] = (uint8_t) ((inOut->h[i] >> 24u) & 0xFFu);
        out[i * 4 + 1] = (uint8_t) ((inOut->h[i] >> 16u) & 0xFFu);
        out[i * 4 + 2] = (uint8_t) ((inOut->h[i] >> 8u) & 0xFFu);
        out[i * 4 + 3] = (uint8_t) ((inOut->h[i] >> 0u) & 0xFFu);
    }
    SHA256$$$Init(inOut);
    return CCL_OK;
}

int32_t sha256(uint8_t out[SHA256_DIGEST_SIZE], const void *in, const size_t inSize) {
    SHA256_Context ctx;
    int32_t retCode = SHA256$$$Init(&ctx);
    if (CCL_OK != retCode) {
        return retCode;
    }
    retCode = SHA256$$$Update(&ctx, in, inSize);
    if (CCL_OK != retCode) {
        return retCode;
    }
    return SHA256$$$Final(out, &ctx);
}

#undef SHA256_ROUND
#undef SHA256_SMALLSIGMA1
#undef SHA256_SMALLSIGMA0
#undef SHA256_BIGSIGMA1
#undef SHA256_BIGSIGMA0
#undef SHA256_MAJ
#undef SHA256_CH
#undef SHA256_SHR
#undef SHA256_ROR
#undef SHA256_BLOCK_SIZE

#endif //defined(CCL_IMPLEMENTATION)

#endif //_CIPHER_SHA256_YMZAXRXXWWRKNEBXSYDPP4W5_H
