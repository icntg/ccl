#include <string.h>
#include "cutest/cutest.h"

#include "../codec.h"
#include "../crypto.h"

// The base64 codec in its three forms of text, and the base64 of the C layer.
static void TestCodecBase64(CuTest *tc) {
    char text[32];
    uint8_t bytes[8];
    size_t size = 0;
    size_t errorPos = 0;

    // Standard alphabet with padding.
    CuAssertIntEquals(tc, CCL_OK, Codec$$$Base64EncodedSize(&size, 1, 0));
    CuAssertIntEquals(tc, 4, (int) size);
    CuAssertIntEquals(tc, CCL_OK, Codec$$$Base64Encode(text, "f", 1, 0));
    CuAssertStrEquals(tc, "Zg==", text);
    CuAssertIntEquals(tc, CCL_OK, Codec$$$Base64Encode(text, "foobar", 6, 0));
    CuAssertStrEquals(tc, "Zm9vYmFy", text);

    // The two characters that differ between the alphabets.
    const uint8_t edge[2] = {0xFB, 0xFF};
    CuAssertIntEquals(tc, CCL_OK, Codec$$$Base64Encode(text, edge, 2, 0));
    CuAssertStrEquals(tc, "+/8=", text);
    CuAssertIntEquals(tc, CCL_OK, Codec$$$Base64EncodedSize(&size, 2, CODEC_BASE64_URL | CODEC_BASE64_NO_PAD));
    CuAssertIntEquals(tc, 3, (int) size);
    CuAssertIntEquals(tc, CCL_OK, Codec$$$Base64Encode(text, edge, 2, CODEC_BASE64_URL | CODEC_BASE64_NO_PAD));
    CuAssertStrEquals(tc, "-_8", text);

    CuAssertIntEquals(tc, CCL_OK, Codec$$$Base64Decode(bytes, &size, &errorPos, "+/8=", 4, sizeof(bytes), 0));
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
    // An output buffer that is too small.
    CuAssertIntEquals(tc, CCL_ERROR_ARGUMENT,
                      Codec$$$Base64Decode(bytes, &size, &errorPos, "Zm9vYmFy", 8, 1, 0));

    // The base64 of the C layer: the url alphabet with padding.
    CuAssertIntEquals(tc, CCL_OK, Codec$$$UrlSafeBase64Encode(text, edge, 2));
    CuAssertStrEquals(tc, "-_8=", text);
    char *endPtr = text;
    CuAssertIntEquals(tc, CCL_OK, Codec$$$UrlSafeBase64Decode(bytes, &size, &endPtr, "-_8="));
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

    CuAssertIntEquals(tc, CCL_OK, Codec$$$Base16Encode(text, bytes, 8));
    CuAssertStrEquals(tc, "00017f80ffabcdef", text);
    CuAssertIntEquals(tc, CCL_OK, Codec$$$HexEncode(text, bytes, 8, 1));
    CuAssertStrEquals(tc, "00017F80FFABCDEF", text);
    // Both cases decode.
    CuAssertIntEquals(tc, CCL_OK, Codec$$$HexDecode(back, &errorPos, text, 16));
    CuAssertTrue(tc, 0 == memcmp(bytes, back, 8));
    CuAssertIntEquals(tc, CODEC_ERROR_CHARACTER, Codec$$$HexDecode(back, &errorPos, "00g0", 4));
    CuAssertIntEquals(tc, 2, (int) errorPos);
    CuAssertIntEquals(tc, CODEC_ERROR_LENGTH, Codec$$$HexDecode(back, &errorPos, "abc", 3));
}

// The length codec of the crypto block: the UTF-8 form, up to 2^31 - 1 in six bytes.
static void TestCodecLength(CuTest *tc) {
    uint8_t text[CRYPTO_INTEGER_MAX_SIZE];
    size_t size = 0;
    int64_t value = 0;
    // One byte below 128, two bytes from 128 on: the UTF-8 form.
    const int64_t values[] = {0, 1, 127, 128, 4095, 4096, 0x7FFFFFF};

    CuAssertIntEquals(tc, CCL_OK, Crypto$$$EncodeInteger(text, &size, 127));
    CuAssertIntEquals(tc, 1, (int) size);
    CuAssertTrue(tc, 0x7F == text[0]);
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$EncodeInteger(text, &size, 128));
    CuAssertIntEquals(tc, 2, (int) size);
    CuAssertTrue(tc, 0xC2 == text[0] && 0x80 == text[1]);
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$DecodeInteger(&value, &size, text, 2));
    CuAssertTrue(tc, 128 == value);
    CuAssertIntEquals(tc, 2, (int) size);

    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        CuAssertIntEquals(tc, CCL_OK, Crypto$$$EncodeInteger(text, &size, values[i]));
        CuAssertIntEquals(tc, CCL_OK, Crypto$$$DecodeInteger(&value, &size, text, size));
        CuAssertTrue(tc, values[i] == value);
    }

    // Six bytes are the most: five carry six bits each and the first one carries a single bit.
    CuAssertIntEquals(tc, CRYPTO_ERROR_RANGE, Crypto$$$EncodeInteger(text, &size, -1));
    CuAssertIntEquals(tc, CRYPTO_ERROR_RANGE, Crypto$$$EncodeInteger(text, &size, CRYPTO_INTEGER_MAX + 1));
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$EncodeInteger(text, &size, CRYPTO_INTEGER_MAX));
    CuAssertIntEquals(tc, 6, (int) size);
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$DecodeInteger(&value, &size, text, 6));
    CuAssertTrue(tc, CRYPTO_INTEGER_MAX == value);

    // The field must fit in the bytes that are given.
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$EncodeInteger(text, &size, 128));
    CuAssertIntEquals(tc, CRYPTO_ERROR_TRUNCATED, Crypto$$$DecodeInteger(&value, &size, text, 1));
    CuAssertIntEquals(tc, CRYPTO_ERROR_TRUNCATED, Crypto$$$DecodeInteger(&value, &size, text, 0));
    // A leading byte of seven one bits announces no field; a byte that is not a continuation byte.
    const uint8_t none[2] = {0xFE, 0x80};
    const uint8_t broken[2] = {0xC2, 0x41};
    CuAssertIntEquals(tc, CRYPTO_ERROR_FORMAT, Crypto$$$DecodeInteger(&value, &size, none, 2));
    CuAssertIntEquals(tc, CRYPTO_ERROR_FORMAT, Crypto$$$DecodeInteger(&value, &size, broken, 2));
    CuAssertIntEquals(tc, CCL_ERROR_ARGUMENT, Crypto$$$EncodeInteger(NULL, &size, 1));
}

CuSuite* TestCodecSuite() {
    CuSuite *suite = CuSuiteNew();
    SUITE_ADD_TEST(suite, TestCodecBase64);
    SUITE_ADD_TEST(suite, TestCodecHex);
    SUITE_ADD_TEST(suite, TestCodecLength);
    return suite;
}
