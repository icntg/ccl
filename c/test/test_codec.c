#include <string.h>
#include <errno.h>
#include "cutest/cutest.h"

#include "../utility/crypto/crypto.h"
#include "../vendor/codec/base64.h"

// The base64 codec in its three forms of text, and the base64 of the C layer.
static void TestCodecBase64(CuTest *tc) {
    char text[32];
    uint8_t bytes[8];
    size_t size = 0;
    size_t errorPos = 0;

    // Standard alphabet with padding.
    CuAssertIntEquals(tc, 0, Codec$$$Base64EncodedSize(&size, 1, 0));
    CuAssertIntEquals(tc, 4, (int) size);
    CuAssertIntEquals(tc, 0, Codec$$$Base64Encode(text, "f", 1, 0));
    CuAssertStrEquals(tc, "Zg==", text);
    CuAssertIntEquals(tc, 0, Codec$$$Base64Encode(text, "foobar", 6, 0));
    CuAssertStrEquals(tc, "Zm9vYmFy", text);

    // The two characters that differ between the alphabets.
    const uint8_t edge[2] = {0xFB, 0xFF};
    CuAssertIntEquals(tc, 0, Codec$$$Base64Encode(text, edge, 2, 0));
    CuAssertStrEquals(tc, "+/8=", text);
    CuAssertIntEquals(tc, 0, Codec$$$Base64EncodedSize(&size, 2, CODEC_BASE64_URL | CODEC_BASE64_NO_PAD));
    CuAssertIntEquals(tc, 3, (int) size);
    CuAssertIntEquals(tc, 0, Codec$$$Base64Encode(text, edge, 2, CODEC_BASE64_URL | CODEC_BASE64_NO_PAD));
    CuAssertStrEquals(tc, "-_8", text);

    CuAssertIntEquals(tc, 0, Codec$$$Base64Decode(bytes, &size, &errorPos, "+/8=", 4, sizeof(bytes), 0));
    CuAssertIntEquals(tc, 2, (int) size);
    CuAssertTrue(tc, 0 == memcmp(edge, bytes, 2));

    // Canonical text only: padding in unpadded text, and bits after the last byte that are not zero.
    CuAssertIntEquals(tc, CODEC_ERROR_LENGTH,
                      Codec$$$Base64Decode(bytes, &size, &errorPos, "-_8=", 4, sizeof(bytes),
                                           CODEC_BASE64_URL | CODEC_BASE64_NO_PAD | CODEC_BASE64_STRICT));
    CuAssertIntEquals(tc, 3, (int) errorPos);
    CuAssertIntEquals(tc, CODEC_ERROR_CANONICAL,
                      Codec$$$Base64Decode(bytes, &size, &errorPos, "Zh==", 4, sizeof(bytes), CODEC_BASE64_STRICT));
    // An incomplete group, and a character of the other alphabet.
    CuAssertIntEquals(tc, CODEC_ERROR_LENGTH,
                      Codec$$$Base64Decode(bytes, &size, &errorPos, "Zg=", 3, sizeof(bytes), 0));
    CuAssertIntEquals(tc, CODEC_ERROR_CHARACTER,
                      Codec$$$Base64Decode(bytes, &size, &errorPos, "+/8=", 4, sizeof(bytes), CODEC_BASE64_URL));
    CuAssertIntEquals(tc, 0, (int) errorPos);

    // The base64 of the C layer: the url alphabet with padding.
    CuAssertIntEquals(tc, 0, Codec$$$UrlSafeBase64Encode(text, edge, 2));
    CuAssertStrEquals(tc, "-_8=", text);
    char *endPtr = text;
    CuAssertIntEquals(tc, 0, Codec$$$UrlSafeBase64Decode(bytes, &size, &endPtr, "-_8="));
    CuAssertIntEquals(tc, 2, (int) size);
    CuAssertTrue(tc, 0 == memcmp(edge, bytes, 2));
    CuAssertTrue(tc, NULL == endPtr);
    CuAssertIntEquals(tc, CODEC_ERROR_LENGTH, Codec$$$UrlSafeBase64Decode(bytes, &size, &endPtr, "-_8"));
    CuAssertTrue(tc, NULL != endPtr);
}

static void TestCodecHex(CuTest *tc) {
    const uint8_t bytes[8] = {0x00, 0x01, 0x7F, 0x80, 0xFF, 0xAB, 0xCD, 0xEF};
    char text[32];
    uint8_t back[8];
    size_t errorPos = 0;

    CuAssertIntEquals(tc, 0, Codec$$$Base16Encode(text, bytes, 8));
    CuAssertStrEquals(tc, "00017f80ffabcdef", text);
    CuAssertIntEquals(tc, 0, Codec$$$HexEncode(text, bytes, 8, 1));
    CuAssertStrEquals(tc, "00017F80FFABCDEF", text);
    // Both cases decode.
    CuAssertIntEquals(tc, 0, Codec$$$HexDecode(back, &errorPos, text, 16));
    CuAssertTrue(tc, 0 == memcmp(bytes, back, 8));
    CuAssertIntEquals(tc, CODEC_ERROR_CHARACTER, Codec$$$HexDecode(back, &errorPos, "00g0", 4));
    CuAssertIntEquals(tc, 2, (int) errorPos);
    CuAssertIntEquals(tc, CODEC_ERROR_LENGTH, Codec$$$HexDecode(back, &errorPos, "abc", 3));
}

// The length codec: the UTF-8 form, up to 2^31 - 1 in six bytes.
static void TestCodecLength(CuTest *tc) {
    uint8_t text[8];
    size_t size = 0;
    int64_t value = 0;

    CuAssertIntEquals(tc, 0, Crypto$$$EncodeInteger(127, text, &size));
    CuAssertIntEquals(tc, 1, (int) size);
    CuAssertTrue(tc, 0x7F == text[0]);
    CuAssertIntEquals(tc, 0, Crypto$$$EncodeInteger(128, text, &size));
    CuAssertIntEquals(tc, 2, (int) size);
    CuAssertTrue(tc, 0xC2 == text[0] && 0x80 == text[1]);
    CuAssertIntEquals(tc, 0, Crypto$$$DecodeInteger(text, &value, &size));
    CuAssertTrue(tc, 128 == value);
    CuAssertIntEquals(tc, 2, (int) size);

    // Six bytes are the most: five carry six bits each and the first one carries a single bit.
    CuAssertIntEquals(tc, EINVAL, Crypto$$$EncodeInteger(-1, text, &size));
    CuAssertIntEquals(tc, EINVAL, Crypto$$$EncodeInteger((int64_t) 1 << 42, text, &size));
    CuAssertIntEquals(tc, EINVAL, Crypto$$$EncodeInteger((int64_t) 1 << 31, text, &size));
    CuAssertIntEquals(tc, 0, Crypto$$$EncodeInteger(((int64_t) 1 << 31) - 1, text, &size));
    CuAssertIntEquals(tc, 6, (int) size);
    CuAssertIntEquals(tc, 0, Crypto$$$DecodeInteger(text, &value, &size));
    CuAssertTrue(tc, ((int64_t) 1 << 31) - 1 == value);
}

CuSuite* TestCodecSuite() {
    CuSuite* suite = CuSuiteNew();
    SUITE_ADD_TEST(suite, TestCodecBase64);
    SUITE_ADD_TEST(suite, TestCodecHex);
    SUITE_ADD_TEST(suite, TestCodecLength);
    return suite;
}
