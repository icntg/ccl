#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "cutest/cutest.h"

#include "../utility/crypto/crypto.h"
#include "../vendor/codec/base64.h"

// Encrypts a message with a fixed nonce, then decrypts the stream.
static void TestUtilityCrypto(CuTest *tc) {
    unsigned char nonce[8];
    for(int t = 0; t < 16; t++)
    {
        CuAssertIntEquals(tc, 0, Crypto$$$RandomBufferInsecure(nonce, 8));
        uint8_t* p = nonce;
        for (int i = 0; i < 8; i++)
        {
            printf("%02x", *p);
            p++;
            fflush(stdout);
        }
        puts("");
        fflush(stdout);
    }

    memcpy(nonce, "\xff\xff\xff\xff\xff\xff\xff\xff", 8);
    char a[] = "Things base and vile, holding no quantity, love can transpose to from and dignity: love looks not with the eyes, but with mind. (A Midsummer Night's Dream 1.1)\n\tBase and vile things, which hold no quantity, love can transpose into form and dignity: love does not look with the eyes, but with mind. (A Midsummer Night's Dream 1.1)";
    char key[] = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff";

    uint8_t enc_buf[4096], dec_buf[4096], buffer[8192];
    memset(enc_buf, 0, sizeof(enc_buf));
    memset(dec_buf, 0, sizeof(dec_buf));
    memset(buffer, 0, sizeof(buffer));
    const size_t size = strlen(a) + 1;
    size_t nbytes;
    CuAssertIntEquals(tc, 0, Crypto$$$Encrypt(key, 32, nonce, a, size, enc_buf, enc_buf + 24, &nbytes));
    // The length of the message needs two bytes: the encrypted part is that prefix and the message.
    CuAssertIntEquals(tc, (int) size + 2, (int) nbytes);
    memcpy(enc_buf + 16, nonce, 8);
    Codec$$$Base16Encode(buffer, enc_buf, 16 + nbytes);
    printf("%s\n", buffer);

    CuAssertIntEquals(tc, 0, Crypto$$$DecryptStream(key, 32, enc_buf, dec_buf, &nbytes));
    CuAssertIntEquals(tc, (int) size, (int) nbytes);
    CuAssertStrEquals(tc, a, (char *) dec_buf);

    // A changed byte of the stream fails the verification.
    enc_buf[100] ^= 1;
    CuAssertTrue(tc, 0 != Crypto$$$DecryptStream(key, 32, enc_buf, dec_buf, &nbytes));
}

CuSuite* TestUtilityCryptoSuite() {
    CuSuite* suite = CuSuiteNew();
    SUITE_ADD_TEST(suite, TestUtilityCrypto);
    return suite;
}
