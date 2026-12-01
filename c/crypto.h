/*
 * Crypto block: a small packet cipher for data that has to stay confidential and intact on an
 * untrusted channel, on platforms from Windows XP up.
 *
 * The cipher is RC4 under a key that changes with every packet; the signatures are HMAC-SHA256.
 * A packet on the wire is:
 *
 *   HASH-E[8] | HASH-L[8] | NONCE[8] | LENGTH[1-6] | Encrypted
 *
 *   HASH-E  the first 8 bytes of HMAC(macKey, HASH-L || NONCE || LENGTH || Encrypted): the
 *           integrity of all that follows.
 *   HASH-L  the first 8 bytes of HMAC(macKey, NONCE || LENGTH): the length is verified before
 *           it is used.
 *   LENGTH  the size of the message, in Crypto$$$EncodeInteger.
 *   Encrypted the message under RC4 with encKey.
 *
 *   encKey = HMAC(key = NONCE, message = secret)
 *   macKey = HMAC(key = secret, message = NONCE)
 *
 * The functions return CCL_OK, a positive CRYPTO_ERROR_* value when the input is at fault, or
 * CCL_ERROR_ARGUMENT when the caller made a mistake.
 */
#ifndef CRYPTO_H_SUNSHINE_MAGNIFICENT_JOURNEY_EXEMPLARY_UNDERSTANDING_GRACE_IMMENSE_LIBRARY_PATIENCE_SERENITY_WISDOM_DILIGENCE
#define CRYPTO_H_SUNSHINE_MAGNIFICENT_JOURNEY_EXEMPLARY_UNDERSTANDING_GRACE_IMMENSE_LIBRARY_PATIENCE_SERENITY_WISDOM_DILIGENCE

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "macro.h"
#include "hmac.h"
#include "rc4.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SIZE_NONCE 8u
#define SIZE_HMAC8 8u
#define SIZE_HMAC16 16u
#define SIZE_HMAC32 32u

// The bytes of a packet before the length field: the two signatures and the nonce.
#define SIZE_HEADER (SIZE_HMAC16 + SIZE_NONCE)

// The length field takes at most six bytes, which hold values up to CRYPTO_INTEGER_MAX.
#define CRYPTO_INTEGER_MAX_SIZE 6
#define CRYPTO_INTEGER_MAX 0x7FFFFFFFLL

/* Errors of the input. */
#define CRYPTO_ERROR_RANGE 1 /* a value is outside the range of its encoding */
#define CRYPTO_ERROR_FORMAT 2 /* bytes are not a valid encoding, or a packet is not well formed */
#define CRYPTO_ERROR_TRUNCATED 3 /* a field, or a packet, ends before its first bytes announce */
#define CRYPTO_ERROR_SIGNATURE 4 /* a signature of a packet does not verify */

// A packet on the wire. The length field and the ciphertext follow the nonce.
typedef struct crypto_block_st {
    uint8_t HashE[SIZE_HMAC8]; // mac256(HashL + Nonce + Length + Enc)
    uint8_t HashL[SIZE_HMAC8]; // mac256(Nonce + Length)
    uint8_t Nonce[SIZE_NONCE];
    uint8_t EncodedSizeAndEncrypted[];
} CryptoBlock;

// Fills out with inSize bytes that are not random in any strong sense: the fallback of a system
// that has no source of entropy. The function is not thread safe.
int32_t Crypto$$$RandomBufferInsecure(void *out, size_t inSize);

// Encodes inValue, 0 to CRYPTO_INTEGER_MAX, in the UTF-8 form: one to six bytes in out.
// *outSize receives their number.
int32_t Crypto$$$EncodeInteger(uint8_t out[CRYPTO_INTEGER_MAX_SIZE], size_t *outSize, int64_t inValue);

// Decodes the length field at the start of the inSize bytes of in. *outValue receives the value,
// and *outSize the number of bytes of the field.
int32_t Crypto$$$DecodeInteger(int64_t *outValue, size_t *outSize, const void *in, size_t inSize);

// The number of bytes that Crypto$$$Encrypt writes to outEncrypted for a message of inSize bytes:
// the length field and the ciphertext.
int32_t Crypto$$$EncryptedSize(size_t *outSize, size_t inMessageSize);

// Encrypts inMessage under the secret and the nonce.
//   outHmac16        SIZE_HMAC16 bytes: HASH-E, then HASH-L.
//   outEncrypted     Crypto$$$EncryptedSize(inMessageSize) bytes: the length field, then the ciphertext.
//   outEncryptedSize receives the number of bytes written to outEncrypted.
// inNonce takes SIZE_NONCE bytes; it must not repeat with the same secret.
int32_t Crypto$$$Encrypt(
    void *outHmac16, void *outEncrypted, size_t *outEncryptedSize,
    const void *inSecret, size_t inSecretSize, const void *inNonce,
    const void *inMessage, size_t inMessageSize
);

// Decrypts a packet of inStreamSize bytes. Nothing is written to outMessage before both signatures
// verified. *inOutMessageSize gives the capacity of outMessage and receives the size of the message;
// when the buffer is too small, it receives the size that is needed.
int32_t Crypto$$$DecryptStream(
    void *outMessage, size_t *inOutMessageSize,
    const void *inSecret, size_t inSecretSize, const void *inStream, size_t inStreamSize
);

// As Crypto$$$DecryptStream, with the two signatures, the nonce, and the length field with the
// ciphertext given apart.
int32_t Crypto$$$Decrypt(
    void *outMessage, size_t *inOutMessageSize,
    const void *inSecret, size_t inSecretSize,
    const void *inHmac16, const void *inNonce, const void *inEncoded, size_t inEncodedSize
);

// As Crypto$$$DecryptStream, with the packet in a CryptoBlock of inBlockSize bytes.
int32_t Crypto$$$DecryptBlock(
    void *outMessage, size_t *inOutMessageSize,
    const void *inSecret, size_t inSecretSize, const CryptoBlock *inBlock, size_t inBlockSize
);

#ifdef __cplusplus
}
#endif

#if defined(CCL_IMPLEMENTATION)

/* Compares inSize bytes without showing, by the time that it takes, where they differ.
 * Returns zero when they are equal. */
static uint8_t cryptoDifference(const void *inA, const void *inB, const size_t inSize) {
    const uint8_t *a = (const uint8_t *) inA;
    const uint8_t *b = (const uint8_t *) inB;
    volatile uint8_t difference = 0;
    for (size_t i = 0; i < inSize; i++) {
        difference |= (uint8_t) (a[i] ^ b[i]);
    }
    return difference;
}

/* The keys of a packet: encKey encrypts the message, and macKey signs the packet. */
static int32_t calcKeys(
    uint8_t outEncKey[SIZE_HMAC32], uint8_t outMacKey[SIZE_HMAC32],
    const void *inSecret, const size_t inSecretSize, const void *inNonce
) {
    if (NULL == outEncKey || NULL == outMacKey || NULL == inSecret || 0 == inSecretSize || NULL == inNonce) {
        return CCL_ERROR_ARGUMENT;
    }
    int32_t retCode = hmac256(outEncKey, inSecret, inSecretSize, inNonce, SIZE_NONCE);
    if (CCL_OK != retCode) {
        return retCode;
    }
    return hmac256(outMacKey, inNonce, SIZE_NONCE, inSecret, inSecretSize);
}

int32_t Crypto$$$RandomBufferInsecure(void *out, const size_t inSize) {
    if (NULL == out || 0 == inSize) {
        return CCL_ERROR_ARGUMENT;
    }
    // The seed mixes what changes between two calls on a system that has no source of entropy:
    // the time, the addresses, the size, the first bytes of the buffer, and the previous call.
    static unsigned int lastRound = 0;
    unsigned int first = 0;
    memcpy(&first, out, inSize < sizeof(first) ? inSize : sizeof(first));
    const unsigned int seed = (unsigned int) (
        ~((unsigned int) time(NULL) ^ (uintptr_t) out ^ (uintptr_t) &inSize ^ (unsigned int) inSize ^ first)
        ^ lastRound);
    memset(out, 0, inSize);
    srand(seed);
    for (size_t i = 0; i < inSize; i++) {
        const int r = rand(); // NOLINT(cert-msc30-c, cert-msc50-cpp)
        const uint8_t n = (uint8_t) (r & 0xff);
        ((uint8_t *) out)[i] = n;
        lastRound = lastRound * 1103515245u + (unsigned int) r + (unsigned int) i;
    }
    return CCL_OK;
}

int32_t Crypto$$$EncodeInteger(uint8_t out[CRYPTO_INTEGER_MAX_SIZE], size_t *outSize, const int64_t inValue) {
    if (NULL == out || NULL == outSize) {
        return CCL_ERROR_ARGUMENT;
    }
    *outSize = 0;
    if (0 > inValue || CRYPTO_INTEGER_MAX < inValue) {
        return CRYPTO_ERROR_RANGE;
    }
    if (128 > inValue) {
        out[0] = (uint8_t) inValue;
        *outSize = 1;
        return CCL_OK;
    }
    // The bytes come out in the reverse order: the continuation bytes first, the leading byte last.
    uint8_t reversed[CRYPTO_INTEGER_MAX_SIZE];
    size_t size = 0;
    int64_t rest = inValue;
    while (0 < rest) {
        reversed[size++] = (uint8_t) (0x80 | (rest & 0x3f));
        rest >>= 6;
        // The payload bits that the leading byte has left for what remains of the value.
        const int leadingBits = 8 - (int) size - 2;
        if (rest >= ((int64_t) 1 << leadingBits)) {
            continue;
        }
        // As many one bits as continuation bytes, then a zero bit, then the rest of the value.
        const int64_t leading = (((int64_t) 1 << (size + 1)) - 1) << (leadingBits + 1);
        reversed[size++] = (uint8_t) (leading | rest);
        break;
    }
    for (size_t i = 0; i < size; i++) {
        out[i] = reversed[size - i - 1];
    }
    *outSize = size;
    return CCL_OK;
}

int32_t Crypto$$$DecodeInteger(int64_t *outValue, size_t *outSize, const void *in, const size_t inSize) {
    if (NULL == outValue || NULL == outSize || (NULL == in && 0 != inSize)) {
        return CCL_ERROR_ARGUMENT;
    }
    *outValue = 0;
    *outSize = 0;
    if (0 == inSize) {
        return CRYPTO_ERROR_TRUNCATED;
    }
    const uint8_t *bytes = (const uint8_t *) in;
    const uint8_t leading = bytes[0];
    if (0 == (leading >> 7)) {
        *outValue = leading;
        *outSize = 1;
        return CCL_OK;
    }
    // The one bits before the first zero bit of the leading byte give the size of the field.
    size_t size = 0;
    for (size_t ones = 0; ones <= CRYPTO_INTEGER_MAX_SIZE; ones++) {
        if (0 == ((leading >> (7 - ones)) & 1u)) {
            size = ones;
            break;
        }
    }
    if (0 == size) {
        return CRYPTO_ERROR_FORMAT;
    }
    if (size > inSize) {
        return CRYPTO_ERROR_TRUNCATED;
    }
    int64_t tail = 0;
    for (size_t i = 1; i < size; i++) {
        if (2 != (bytes[i] >> 6)) {
            return CRYPTO_ERROR_FORMAT;
        }
        tail = (tail << 6) | (bytes[i] & 0x3f);
    }
    const uint8_t mask = (uint8_t) ((1 << (8 - size)) - 1);
    *outValue = ((int64_t) (leading & mask) << (6 * (size - 1))) | tail;
    *outSize = size;
    return CCL_OK;
}

int32_t Crypto$$$EncryptedSize(size_t *outSize, const size_t inMessageSize) {
    if (NULL == outSize) {
        return CCL_ERROR_ARGUMENT;
    }
    uint8_t length[CRYPTO_INTEGER_MAX_SIZE];
    size_t lengthSize = 0;
    const int32_t retCode = Crypto$$$EncodeInteger(length, &lengthSize, (int64_t) inMessageSize);
    if (CCL_OK != retCode) {
        return retCode;
    }
    *outSize = lengthSize + inMessageSize;
    return CCL_OK;
}

int32_t Crypto$$$Encrypt(
    void *outHmac16, void *outEncrypted, size_t *outEncryptedSize,
    const void *inSecret, const size_t inSecretSize, const void *inNonce,
    const void *inMessage, const size_t inMessageSize
) {
    if (NULL == outHmac16 || NULL == outEncrypted || NULL == outEncryptedSize ||
        NULL == inSecret || 0 == inSecretSize || NULL == inNonce ||
        NULL == inMessage || 0 == inMessageSize) {
        return CCL_ERROR_ARGUMENT;
    }
    int32_t retCode = CCL_OK;
    uint8_t encKey[SIZE_HMAC32];
    uint8_t macKey[SIZE_HMAC32];
    uint8_t hash[SIZE_HMAC32];
    HMAC256_Context ctx;
    size_t lengthSize = 0;
    memset(encKey, 0, sizeof(encKey));
    memset(macKey, 0, sizeof(macKey));
    memset(hash, 0, sizeof(hash));
    memset(&ctx, 0, sizeof(ctx));

    // The length field comes first; the ciphertext follows it.
    retCode = Crypto$$$EncodeInteger(outEncrypted, &lengthSize, (int64_t) inMessageSize);
    if (CCL_OK != retCode) {
        goto __ERROR__;
    }
    retCode = calcKeys(encKey, macKey, inSecret, inSecretSize, inNonce);
    if (CCL_OK != retCode) {
        goto __ERROR__;
    }

    // HashL: the nonce and the length field. Its first SIZE_HMAC8 bytes are signL.
    retCode = HMAC256$$$Init(&ctx, macKey, SIZE_HMAC32);
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Update(&ctx, inNonce, SIZE_NONCE);
    }
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Update(&ctx, outEncrypted, lengthSize);
    }
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Final(hash, &ctx);
    }
    if (CCL_OK != retCode) {
        goto __ERROR__;
    }
    memmove((uint8_t *) outHmac16 + SIZE_HMAC8, hash, SIZE_HMAC8);

    retCode = rc4((uint8_t *) outEncrypted + lengthSize, inMessage, inMessageSize, encKey, SIZE_HMAC32);
    if (CCL_OK != retCode) {
        goto __ERROR__;
    }

    // HashE: signL, the nonce, the length field and the ciphertext. Its first SIZE_HMAC8 bytes are signE.
    retCode = HMAC256$$$Init(&ctx, macKey, SIZE_HMAC32);
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Update(&ctx, hash, SIZE_HMAC8);
    }
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Update(&ctx, inNonce, SIZE_NONCE);
    }
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Update(&ctx, outEncrypted, lengthSize + inMessageSize);
    }
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Final(hash, &ctx);
    }
    if (CCL_OK != retCode) {
        goto __ERROR__;
    }
    memmove(outHmac16, hash, SIZE_HMAC8);

    *outEncryptedSize = lengthSize + inMessageSize;
    goto __FREE__;
__ERROR__:
    PASS;
__FREE__:
    // The keys of the packet do not outlive it.
    memset(encKey, 0, sizeof(encKey));
    memset(macKey, 0, sizeof(macKey));
    memset(hash, 0, sizeof(hash));
    memset(&ctx, 0, sizeof(ctx));
    return retCode;
}

int32_t Crypto$$$Decrypt(
    void *outMessage, size_t *inOutMessageSize,
    const void *inSecret, const size_t inSecretSize,
    const void *inHmac16, const void *inNonce, const void *inEncoded, const size_t inEncodedSize
) {
    if (NULL == outMessage || NULL == inOutMessageSize || NULL == inSecret || 0 == inSecretSize ||
        NULL == inHmac16 || NULL == inNonce || (NULL == inEncoded && 0 != inEncodedSize)) {
        return CCL_ERROR_ARGUMENT;
    }
    int32_t retCode = CCL_OK;
    const uint8_t *signE = (const uint8_t *) inHmac16;
    const uint8_t *signL = signE + SIZE_HMAC8;
    uint8_t encKey[SIZE_HMAC32];
    uint8_t macKey[SIZE_HMAC32];
    uint8_t expected[SIZE_HMAC32];
    HMAC256_Context ctx;
    int64_t messageSize = 0;
    size_t lengthSize = 0;
    memset(encKey, 0, sizeof(encKey));
    memset(macKey, 0, sizeof(macKey));
    memset(expected, 0, sizeof(expected));
    memset(&ctx, 0, sizeof(ctx));

    // 1. The length field must be complete, and the ciphertext must be as long as it says.
    retCode = Crypto$$$DecodeInteger(&messageSize, &lengthSize, inEncoded, inEncodedSize);
    if (CCL_OK != retCode) {
        goto __ERROR__;
    }
    if ((size_t) messageSize + lengthSize != inEncodedSize) {
        retCode = (size_t) messageSize + lengthSize < inEncodedSize ? CRYPTO_ERROR_FORMAT
                                                                  : CRYPTO_ERROR_TRUNCATED;
        goto __ERROR__;
    }
    retCode = calcKeys(encKey, macKey, inSecret, inSecretSize, inNonce);
    if (CCL_OK != retCode) {
        goto __ERROR__;
    }

    // 2. Verify signL: the nonce and the length field.
    retCode = HMAC256$$$Init(&ctx, macKey, SIZE_HMAC32);
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Update(&ctx, inNonce, SIZE_NONCE);
    }
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Update(&ctx, inEncoded, lengthSize);
    }
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Final(expected, &ctx);
    }
    if (CCL_OK != retCode) {
        goto __ERROR__;
    }
    if (0 != cryptoDifference(expected, signL, SIZE_HMAC8)) {
        retCode = CRYPTO_ERROR_SIGNATURE;
        goto __ERROR__;
    }

    // 3. Verify signE: signL, the nonce, the length field and the ciphertext.
    retCode = HMAC256$$$Init(&ctx, macKey, SIZE_HMAC32);
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Update(&ctx, signL, SIZE_HMAC8);
    }
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Update(&ctx, inNonce, SIZE_NONCE);
    }
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Update(&ctx, inEncoded, inEncodedSize);
    }
    if (CCL_OK == retCode) {
        retCode = HMAC256$$$Final(expected, &ctx);
    }
    if (CCL_OK != retCode) {
        goto __ERROR__;
    }
    if (0 != cryptoDifference(expected, signE, SIZE_HMAC8)) {
        retCode = CRYPTO_ERROR_SIGNATURE;
        goto __ERROR__;
    }

    // 4. The message. A buffer that is too small gets the size that is needed.
    if (*inOutMessageSize < (size_t) messageSize) {
        *inOutMessageSize = (size_t) messageSize;
        retCode = CCL_ERROR_ARGUMENT;
        goto __ERROR__;
    }
    retCode = rc4(outMessage, (const uint8_t *) inEncoded + lengthSize, (size_t) messageSize, encKey,
                  SIZE_HMAC32);
    if (CCL_OK != retCode) {
        goto __ERROR__;
    }
    *inOutMessageSize = (size_t) messageSize;
    goto __FREE__;
__ERROR__:
    PASS;
__FREE__:
    // The keys of the packet do not outlive it.
    memset(encKey, 0, sizeof(encKey));
    memset(macKey, 0, sizeof(macKey));
    memset(expected, 0, sizeof(expected));
    memset(&ctx, 0, sizeof(ctx));
    return retCode;
}

int32_t Crypto$$$DecryptStream(
    void *outMessage, size_t *inOutMessageSize,
    const void *inSecret, const size_t inSecretSize, const void *inStream, const size_t inStreamSize
) {
    if (NULL == inStream && 0 != inStreamSize) {
        return CCL_ERROR_ARGUMENT;
    }
    // Without the two signatures and the nonce, there is no packet.
    if (SIZE_HEADER > inStreamSize) {
        return CRYPTO_ERROR_TRUNCATED;
    }
    const uint8_t *stream = (const uint8_t *) inStream;
    return Crypto$$$Decrypt(outMessage, inOutMessageSize, inSecret, inSecretSize,
                            stream, stream + SIZE_HMAC16, stream + SIZE_HEADER, inStreamSize - SIZE_HEADER);
}

int32_t Crypto$$$DecryptBlock(
    void *outMessage, size_t *inOutMessageSize,
    const void *inSecret, const size_t inSecretSize, const CryptoBlock *inBlock, const size_t inBlockSize
) {
    return Crypto$$$DecryptStream(outMessage, inOutMessageSize, inSecret, inSecretSize, inBlock, inBlockSize);
}

#endif //defined(CCL_IMPLEMENTATION)

#endif //CRYPTO_H_SUNSHINE_MAGNIFICENT_JOURNEY_EXEMPLARY_UNDERSTANDING_GRACE_IMMENSE_LIBRARY_PATIENCE_SERENITY_WISDOM_DILIGENCE
