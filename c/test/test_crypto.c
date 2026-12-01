#include <string.h>
#include "cutest/cutest.h"

#include "../codec.h"
#include "../crypto.h"

// The bytes of a string literal, without its terminator.
#define BYTES(text) (const uint8_t *) (text), sizeof(text) - 1

// Compares inSize bytes of in with the hex digits of expected.
static void AssertHex(CuTest *tc, const char *expected, const uint8_t *in, size_t inSize) {
    char text[129];
    CuAssertIntEquals(tc, CCL_OK, Codec$$$HexEncode(text, in, inSize, 0));
    CuAssertStrEquals(tc, expected, text);
}

// The published vectors: FIPS 180-2 for SHA-256, the HMAC example of RFC 2104 for HMAC-SHA256, and
// the RC4 example of "Plaintext" under "Key".
static void TestCryptoPrimitives(CuTest *tc) {
    uint8_t digest[SHA256_DIGEST_SIZE];
    uint8_t stream[10] = {0};

    CuAssertIntEquals(tc, CCL_OK, sha256(digest, BYTES("abc")));
    AssertHex(tc, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", digest, sizeof(digest));

    // SHA256$$$Final resets the context: a second message gives its own digest.
    SHA256_Context context;
    CuAssertIntEquals(tc, CCL_OK, SHA256$$$Init(&context));
    CuAssertIntEquals(tc, CCL_OK, SHA256$$$Update(&context, BYTES("a")));
    CuAssertIntEquals(tc, CCL_OK, SHA256$$$Update(&context, BYTES("bc")));
    CuAssertIntEquals(tc, CCL_OK, SHA256$$$Final(digest, &context));
    AssertHex(tc, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", digest, sizeof(digest));
    CuAssertIntEquals(tc, CCL_OK, SHA256$$$Update(&context, BYTES("abc")));
    CuAssertIntEquals(tc, CCL_OK, SHA256$$$Final(digest, &context));
    AssertHex(tc, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", digest, sizeof(digest));

    CuAssertIntEquals(tc, CCL_OK, hmac256(digest, BYTES("The quick brown fox jumps over the lazy dog"), BYTES("key")));
    AssertHex(tc, "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8", digest, sizeof(digest));

    CuAssertIntEquals(tc, CCL_OK, rc4(stream, BYTES("Plaintext"), BYTES("Key")));
    AssertHex(tc, "bbf316e8d940af0ad3", stream, 9);
    // The stream comes back in place.
    CuAssertIntEquals(tc, CCL_OK, rc4(stream, stream, 9, BYTES("Key")));
    CuAssertStrEquals(tc, "Plaintext", (const char *) stream);
}

// Encrypts a message with a fixed nonce, then decrypts the packet.
static void TestCryptoBlock(CuTest *tc) {
    unsigned char nonce[SIZE_NONCE];
    uint8_t first[16] = {0};
    uint8_t second[16] = {0};
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$RandomBufferInsecure(first, sizeof(first)));
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$RandomBufferInsecure(second, sizeof(second)));
    CuAssertTrue(tc, 0 != memcmp(first, second, sizeof(first)));
    // A buffer that is shorter than a word.
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$RandomBufferInsecure(first, 1));
    CuAssertIntEquals(tc, CCL_ERROR_ARGUMENT, Crypto$$$RandomBufferInsecure(NULL, 16));

    memcpy(nonce, "\xff\xff\xff\xff\xff\xff\xff\xff", SIZE_NONCE);
    char message[] = "Things base and vile, holding no quantity, love can transpose to from and dignity: love looks not with the eyes, but with mind. (A Midsummer Night's Dream 1.1)\n\tBase and vile things, which hold no quantity, love can transpose into form and dignity: love does not look with the eyes, but with mind. (A Midsummer Night's Dream 1.1)";
    char key[] = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff";
    uint8_t signature[SIZE_HMAC16] = {0};
    uint8_t packet[4096] = {0};
    char decrypted[4096] = {0};
    size_t encryptedSize = 0;
    size_t size = 0;
    const size_t messageSize = strlen(message) + 1;

    // The length of the message needs two bytes: the encrypted part is that prefix and the message.
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$EncryptedSize(&encryptedSize, messageSize));
    CuAssertIntEquals(tc, messageSize + 2, encryptedSize);
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$Encrypt(signature, packet + SIZE_HEADER, &encryptedSize, key, 32, nonce,
                                                  message, messageSize));
    CuAssertIntEquals(tc, messageSize + 2, encryptedSize);
    memcpy(packet, signature, SIZE_HMAC16);
    memcpy(packet + SIZE_HMAC16, nonce, SIZE_NONCE);
    const size_t packetSize = SIZE_HEADER + encryptedSize;

    // The stream, the fields apart, and the block all give the message back.
    size = sizeof(decrypted);
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$DecryptStream(decrypted, &size, key, 32, packet, packetSize));
    CuAssertIntEquals(tc, messageSize, size);
    CuAssertStrEquals(tc, message, decrypted);
    size = sizeof(decrypted);
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$Decrypt(decrypted, &size, key, 32, packet, packet + SIZE_HMAC16,
                                                   packet + SIZE_HEADER, encryptedSize));
    CuAssertIntEquals(tc, messageSize, size);
    size = sizeof(decrypted);
    CuAssertIntEquals(tc, CCL_OK, Crypto$$$DecryptBlock(decrypted, &size, key, 32, (const CryptoBlock *) packet,
                                                        packetSize));
    CuAssertIntEquals(tc, messageSize, size);

    // A buffer that is too small gets the size that is needed.
    size = 4;
    CuAssertIntEquals(tc, CCL_ERROR_ARGUMENT, Crypto$$$DecryptStream(decrypted, &size, key, 32, packet, packetSize));
    CuAssertIntEquals(tc, messageSize, size);

    // Another secret does not verify, and nothing is written to the message buffer.
    memset(decrypted, 0, sizeof(decrypted));
    size = sizeof(decrypted);
    CuAssertIntEquals(tc, CRYPTO_ERROR_SIGNATURE,
                      Crypto$$$DecryptStream(decrypted, &size, "\x01\x02", 2, packet, packetSize));
    CuAssertTrue(tc, 0 == decrypted[0]);

    // A changed length field does not agree with the size of the packet any more: the packet is
    // refused before a signature is computed.
    packet[25] ^= 1;
    size = sizeof(decrypted);
    CuAssertTrue(tc, CCL_OK != Crypto$$$DecryptStream(decrypted, &size, key, 32, packet, packetSize));
    packet[25] ^= 1;
    // A changed byte of the ciphertext does not verify.
    packet[100] ^= 1;
    size = sizeof(decrypted);
    CuAssertIntEquals(tc, CRYPTO_ERROR_SIGNATURE,
                      Crypto$$$DecryptStream(decrypted, &size, key, 32, packet, packetSize));
    packet[100] ^= 1;

    // A packet that ends before the nonce, inside the length field, or inside the ciphertext, is refused.
    for (size_t cut = 0; cut < SIZE_HEADER; cut++) {
        size = sizeof(decrypted);
        CuAssertIntEquals(tc, CRYPTO_ERROR_TRUNCATED,
                          Crypto$$$DecryptStream(decrypted, &size, key, 32, packet, cut));
    }
    size = sizeof(decrypted);
    CuAssertIntEquals(tc, CRYPTO_ERROR_TRUNCATED,
                      Crypto$$$DecryptStream(decrypted, &size, key, 32, packet, SIZE_HEADER + 1));
    size = sizeof(decrypted);
    CuAssertIntEquals(tc, CRYPTO_ERROR_TRUNCATED,
                      Crypto$$$DecryptStream(decrypted, &size, key, 32, packet, packetSize - 10));
    // A byte after the ciphertext is not part of the packet.
    size = sizeof(decrypted);
    CuAssertIntEquals(tc, CRYPTO_ERROR_FORMAT,
                      Crypto$$$DecryptStream(decrypted, &size, key, 32, packet, packetSize + 1));

    // Arguments that are missing.
    CuAssertIntEquals(tc, CCL_ERROR_ARGUMENT,
                      Crypto$$$Encrypt(signature, packet, &encryptedSize, key, 32, nonce, message, 0));
    CuAssertIntEquals(tc, CCL_ERROR_ARGUMENT, Crypto$$$DecryptStream(decrypted, &size, NULL, 0, packet, packetSize));
}

CuSuite* TestUtilityCryptoSuite() {
    CuSuite *suite = CuSuiteNew();
    SUITE_ADD_TEST(suite, TestCryptoPrimitives);
    SUITE_ADD_TEST(suite, TestCryptoBlock);
    return suite;
}
