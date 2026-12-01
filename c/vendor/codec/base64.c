#include <string.h>
#include <errno.h>
#include "base64.h"


static const char BASE64_STD_TABLE[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char HEX_UPPER_TABLE[] = "0123456789ABCDEF";

// Padding characters of the last group of a text, by len % 3.
static const size_t PAD_TABLE[] = { 0, 2, 1 };
// Payload bytes of the last, partial group of a text, by the number of its symbols % 4.
static const size_t PAYLOAD_TABLE[] = { 0, 0, 1, 2 };


int32_t Codec$$$Base64EncodedSize(const size_t len, const uint32_t flags) {
    size_t n = 4 * ((len + 2) / 3);
    if (flags & CODEC_BASE64_NO_PAD) {
        n -= PAD_TABLE[len % 3];
    }
    return (int32_t) n;
}

int32_t Codec$$$Base64Encode(const void *in, const size_t len, char *out, const uint32_t flags) {
    if (NULL == in || NULL == out) {
        return EADDRNOTAVAIL;
    }
    const uint8_t *p = (const uint8_t *) in;
    const char *table = (flags & CODEC_BASE64_URL) ? BASE64_ENC_TABLE : BASE64_STD_TABLE;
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
    return 0;
}

/* The value of a character of the alphabet, or -1 when it belongs to neither. */
static int32_t base64Value(const char c, const int url) {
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

int32_t Codec$$$Base64Decode(const char *in, const size_t inSize, void *out, const size_t outCapacity,
                             size_t *outSize, const uint32_t flags, size_t *errorPos) {
    if (NULL == in || NULL == outSize || (NULL == out && 0 != outCapacity)) {
        return EADDRNOTAVAIL;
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
                return EBADMSG;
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
        return EINVAL;
    }
    const size_t bytes = size / 4 * 3 + PAYLOAD_TABLE[size % 4];
    if (bytes > outCapacity) {
        return ERANGE;
    }
    uint8_t *o = (uint8_t *) out;
    uint32_t accumulator = 0;
    size_t pendingBits = 0;
    for (size_t i = 0; i < size; i++) {
        const int32_t value = base64Value(in[i], url);
        if (0 > value) {
            if (NULL != errorPos) {
                *errorPos = i;
            }
            return EBADMSG;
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
        return EBADMSG;
    }
    *outSize = bytes;
    return 0;
}

int32_t Codec$$$UrlSafeBase64Encode(const void *in, const size_t len, char *out) {
    if (NULL == in || len <= 0 || NULL == out) {
        return EADDRNOTAVAIL;
    }
    return Codec$$$Base64Encode(in, len, out, CODEC_BASE64_URL);
}

int32_t Codec$$$UrlSafeBase64Decode(const char *in, void *out, size_t *outSize, char **endPtr) {
    if (NULL == in || NULL == out) {
        return EADDRNOTAVAIL;
    }
    const size_t inSize = strlen(in);
    size_t errorPos = 0;
    const int32_t r = Codec$$$Base64Decode(in, inSize, out, inSize / 4 * 3, outSize, CODEC_BASE64_URL, &errorPos);
    if (NULL != endPtr) {
        *endPtr = 0 == r ? NULL : (char *) (in + errorPos);
    }
    return 0 == r ? 0 : (EINVAL == r ? -1 : -2);
}

int32_t Codec$$$HexEncode(const void *in, const size_t len, char *out, const int32_t upper) {
    if (NULL == in || len <= 0 || NULL == out) {
        return EADDRNOTAVAIL;
    }
    const uint8_t *p = (const uint8_t *) in;
    const char *digits = upper ? HEX_UPPER_TABLE : HEX_CHARS;
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = digits[(p[i] >> 4) & 0x0F];
        out[i * 2 + 1] = digits[p[i] & 0x0F];
    }
    out[len * 2] = '\0';
    return 0;
}

static int32_t hexValue(const char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int32_t Codec$$$HexDecode(const char *in, const size_t len, void *out, size_t *errorPos) {
    if (NULL == in || (NULL == out && 0 != len)) {
        return EADDRNOTAVAIL;
    }
    if (NULL != errorPos) {
        *errorPos = len;
    }
    if (0 != len % 2) {
        return EINVAL;
    }
    uint8_t *o = (uint8_t *) out;
    for (size_t i = 0; i < len; i += 2) {
        const int32_t hi = hexValue(in[i]);
        const int32_t lo = hexValue(in[i + 1]);
        if (0 > hi || 0 > lo) {
            if (NULL != errorPos) {
                *errorPos = 0 > hi ? i : i + 1;
            }
            return EBADMSG;
        }
        o[i / 2] = (uint8_t) ((hi << 4) | lo);
    }
    return 0;
}

int32_t Codec$$$Base16Encode(const void *in, const size_t len, char *out) {
    return Codec$$$HexEncode(in, len, out, 0);
}
