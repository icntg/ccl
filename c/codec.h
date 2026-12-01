/*
 * Codec: hex and base64.
 *
 * base64 is one engine, Codec$$$Base64Encode / Codec$$$Base64Decode, with flags for the alphabet, the
 * padding and a strict mode (CODEC_BASE64_STRICT accepts the canonical text of a byte string only).
 * Codec$$$UrlSafeBase64* is the form that the C layer always used: the url alphabet with '=' padding.
 *
 * The functions return CCL_OK, a positive CODEC_ERROR_* value when the text is not valid in its form,
 * or CCL_ERROR_ARGUMENT when the caller made a mistake.
 */
#ifndef CODEC_H_LANTERN_ORCHARD_MEADOW_PICNIC_VERTEX_CANYON_SUNSHINE
#define CODEC_H_LANTERN_ORCHARD_MEADOW_PICNIC_VERTEX_CANYON_SUNSHINE

#include <stddef.h>
#include <stdint.h>
#include "macro.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BASE64_ENC_TABLE "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
#define HEX_CHARS "0123456789abcdef"

/* Base64: the alphabet and the padding of the text, as flags of the codec functions. */
#define CODEC_BASE64_URL     0x01u /* '-' and '_' instead of '+' and '/' */
#define CODEC_BASE64_NO_PAD  0x02u /* no '=' padding */
#define CODEC_BASE64_STRICT  0x04u /* decoding accepts the canonical text of a byte string only */

/* Errors of the input text. */
#define CODEC_ERROR_LENGTH    1   /* a length, or a padding, that no encoded text of the form has */
#define CODEC_ERROR_CHARACTER 2   /* a character outside the alphabet */
#define CODEC_ERROR_CANONICAL 3   /* text that is not the canonical text of a byte string */

// Writes the number of characters of the base64 text of len bytes to outSize, without the terminator.
int32_t Codec$$$Base64EncodedSize(size_t *outSize, size_t len, uint32_t flags);

// Encodes len bytes of in into out, which must hold the size that Codec$$$Base64EncodedSize gives,
// plus one character: the terminating '\0'.
int32_t Codec$$$Base64Encode(char *out, const void *in, size_t len, uint32_t flags);

// Decodes the inSize characters of in into out, which must hold at least inSize / 4 * 3 bytes, and
// writes the number of bytes to outSize. errorPos receives the index of the character at fault, or
// inSize when there is none; it may be NULL.
int32_t Codec$$$Base64Decode(void *out, size_t *outSize, size_t *errorPos,
                             const char *in, size_t inSize, size_t outCapacity, uint32_t flags);

// The base64 of the C layer: the url alphabet with '=' padding. out must hold
// 4 * ((len + 2) / 3) + 1 characters.
int32_t Codec$$$UrlSafeBase64Encode(char *out, const void *in, size_t len);

// Decodes the strlen(in) characters of in. out must hold strlen(in) / 4 * 3 bytes. While the
// decoding fails, *endPtr receives the position where it stopped; it is NULL after a success.
int32_t Codec$$$UrlSafeBase64Decode(void *out, size_t *outSize, char **endPtr, const char *in);

// hex: 2 * len characters and a terminating '\0'. out must hold 2 * len + 1 characters.
int32_t Codec$$$Base16Encode(char *out, const void *in, size_t len);

// As Codec$$$Base16Encode, with the digits A-F when upper is not zero.
int32_t Codec$$$HexEncode(char *out, const void *in, size_t len, int32_t upper);

// Decodes the 2 * n characters of in into n bytes of out. Both cases of the letters are accepted.
// errorPos receives the index of the character that is not a hex digit; it may be NULL.
int32_t Codec$$$HexDecode(void *out, size_t *errorPos, const char *in, size_t len);

#ifdef __cplusplus
}
#endif

#if defined(CCL_IMPLEMENTATION)

static const char CODEC_BASE64_STD_TABLE[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char CODEC_HEX_UPPER_TABLE[] = "0123456789ABCDEF";

// Padding characters of the last group of a text, by len % 3.
static const size_t CODEC_PAD_TABLE[] = {0, 2, 1};
// Payload bytes of the last, partial group of a text, by the number of its symbols % 4.
static const size_t CODEC_PAYLOAD_TABLE[] = {0, 0, 1, 2};

int32_t Codec$$$Base64EncodedSize(size_t *outSize, const size_t len, const uint32_t flags) {
    if (NULL == outSize) {
        return CCL_ERROR_ARGUMENT;
    }
    size_t n = 4 * ((len + 2) / 3);
    if (flags & CODEC_BASE64_NO_PAD) {
        n -= CODEC_PAD_TABLE[len % 3];
    }
    *outSize = n;
    return CCL_OK;
}

int32_t Codec$$$Base64Encode(char *out, const void *in, const size_t len, const uint32_t flags) {
    if (NULL == in || NULL == out) {
        return CCL_ERROR_ARGUMENT;
    }
    const uint8_t *p = (const uint8_t *) in;
    const char *table = (flags & CODEC_BASE64_URL) ? BASE64_ENC_TABLE : CODEC_BASE64_STD_TABLE;
    size_t i = 0;
    size_t n = 0;
    for (; i + 3 <= len; i += 3) {
        const uint32_t triple = ((uint32_t) p[i] << 16) | ((uint32_t) p[i + 1] << 8) | p[i + 2];
        out[n++] = table[(triple >> 18) & 0x3F];
        out[n++] = table[(triple >> 12) & 0x3F];
        out[n++] = table[(triple >> 6) & 0x3F];
        out[n++] = table[triple & 0x3F];
    }
    if (i < len) {
        // The last group holds one or two bytes: two or three characters, then the padding.
        const size_t rest = len - i;
        const uint32_t triple = ((uint32_t) p[i] << 16)
                                | (2 == rest ? ((uint32_t) p[i + 1] << 8) : 0);
        out[n++] = table[(triple >> 18) & 0x3F];
        out[n++] = table[(triple >> 12) & 0x3F];
        if (2 == rest) {
            out[n++] = table[(triple >> 6) & 0x3F];
        }
        if (!(flags & CODEC_BASE64_NO_PAD)) {
            for (; n % 4 != 0;) {
                out[n++] = '=';
            }
        }
    }
    out[n] = '\0';
    return CCL_OK;
}

/* The value of a character of the alphabet, or -1 when it belongs to neither. */
static int32_t codecBase64Value(const char c, const int url) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (url) {
        if (c == '-') return 62;
        if (c == '_') return 63;
    } else {
        if (c == '+') return 62;
        if (c == '/') return 63;
    }
    return -1;
}

int32_t Codec$$$Base64Decode(void *out, size_t *outSize, size_t *errorPos,
                             const char *in, const size_t inSize, const size_t outCapacity,
                             const uint32_t flags) {
    if (NULL == in || NULL == outSize || (NULL == out && 0 != outCapacity)) {
        return CCL_ERROR_ARGUMENT;
    }
    const int url = 0 != (flags & CODEC_BASE64_URL);
    const int strict = 0 != (flags & CODEC_BASE64_STRICT);
    if (NULL != errorPos) {
        *errorPos = inSize;
    }
    *outSize = 0;

    // The '=' of the padding of the last group, one or two, are not symbols. Unpadded canonical text has none.
    size_t size = inSize;
    if (strict && (flags & CODEC_BASE64_NO_PAD)) {
        for (size_t i = 0; i < inSize; i++) {
            if ('=' == in[i]) {
                if (NULL != errorPos) {
                    *errorPos = i;
                }
                return CODEC_ERROR_LENGTH;
            }
        }
    } else if (0 != size && '=' == in[size - 1]) {
        size--;
        if (0 != size && '=' == in[size - 1]) {
            size--;
        }
    }
    // A padded text is a whole number of groups. Four characters of which one is a symbol hold no byte,
    // and neither does a padding with no symbol.
    if ((!(flags & CODEC_BASE64_NO_PAD) && 0 != inSize % 4) || 1 == size % 4 || (0 == size && 0 != inSize)) {
        return CODEC_ERROR_LENGTH;
    }
    const size_t bytes = size / 4 * 3 + CODEC_PAYLOAD_TABLE[size % 4];
    if (bytes > outCapacity) {
        return CCL_ERROR_ARGUMENT;
    }
    uint8_t *o = (uint8_t *) out;
    uint32_t accumulator = 0;
    size_t pendingBits = 0;
    for (size_t i = 0; i < size; i++) {
        const int32_t value = codecBase64Value(in[i], url);
        if (0 > value) {
            if (NULL != errorPos) {
                *errorPos = i;
            }
            return CODEC_ERROR_CHARACTER;
        }
        accumulator = (accumulator << 6) | (uint32_t) value;
        pendingBits += 6;
        if (pendingBits >= 8) {
            pendingBits -= 8;
            *o++ = (uint8_t) ((accumulator >> pendingBits) & 0xFF);
        }
    }
    // The bits of the last symbol that belong to no byte must be zero: two texts must never decode to the same bytes.
    if (strict && 0 != pendingBits && 0 != (accumulator & ((1u << pendingBits) - 1u))) {
        return CODEC_ERROR_CANONICAL;
    }
    *outSize = bytes;
    return CCL_OK;
}

int32_t Codec$$$UrlSafeBase64Encode(char *out, const void *in, const size_t len) {
    if (0 == len) {
        return CCL_ERROR_ARGUMENT;
    }
    return Codec$$$Base64Encode(out, in, len, CODEC_BASE64_URL);
}

int32_t Codec$$$UrlSafeBase64Decode(void *out, size_t *outSize, char **endPtr, const char *in) {
    if (NULL == in || NULL == out) {
        return CCL_ERROR_ARGUMENT;
    }
    const size_t inSize = strlen(in);
    size_t errorPos = 0;
    const int32_t retCode = Codec$$$Base64Decode(out, outSize, &errorPos, in, inSize, inSize / 4 * 3,
                                                 CODEC_BASE64_URL);
    if (NULL != endPtr) {
        *endPtr = CCL_OK == retCode ? NULL : (char *) (in + errorPos);
    }
    return retCode;
}

int32_t Codec$$$HexEncode(char *out, const void *in, const size_t len, const int32_t upper) {
    if (NULL == in || 0 == len || NULL == out) {
        return CCL_ERROR_ARGUMENT;
    }
    const uint8_t *p = (const uint8_t *) in;
    const char *digits = upper ? CODEC_HEX_UPPER_TABLE : HEX_CHARS;
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = digits[(p[i] >> 4) & 0x0F];
        out[i * 2 + 1] = digits[p[i] & 0x0F];
    }
    out[len * 2] = '\0';
    return CCL_OK;
}

static int32_t codecHexValue(const char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int32_t Codec$$$HexDecode(void *out, size_t *errorPos, const char *in, const size_t len) {
    if (NULL == in || (NULL == out && 0 != len)) {
        return CCL_ERROR_ARGUMENT;
    }
    if (NULL != errorPos) {
        *errorPos = len;
    }
    if (0 != len % 2) {
        return CODEC_ERROR_LENGTH;
    }
    uint8_t *o = (uint8_t *) out;
    for (size_t i = 0; i < len; i += 2) {
        const int32_t hi = codecHexValue(in[i]);
        const int32_t lo = codecHexValue(in[i + 1]);
        if (0 > hi || 0 > lo) {
            if (NULL != errorPos) {
                *errorPos = 0 > hi ? i : i + 1;
            }
            return CODEC_ERROR_CHARACTER;
        }
        o[i / 2] = (uint8_t) ((hi << 4) | lo);
    }
    return CCL_OK;
}

int32_t Codec$$$Base16Encode(char *out, const void *in, const size_t len) {
    return Codec$$$HexEncode(out, in, len, 0);
}

#endif //defined(CCL_IMPLEMENTATION)

#endif //CODEC_H_LANTERN_ORCHARD_MEADOW_PICNIC_VERTEX_CANYON_SUNSHINE
