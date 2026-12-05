/*
 * test_naion448.c - unit tests for the naion448 (curve448) primitives and
 * the CSM engines instantiated from csm_core.h.
 *
 * Test vectors: RFC 8032 section 7.4 (Ed448 pure signatures, including one
 * with-context vector that must fail because this port is contextless),
 * RFC 7748 sections 5.2 / 6.2 (X448) and FIPS 202 SHAKE256 reference
 * outputs (cross-checked against the reference implementation in Python's
 * hashlib).  The generated data lives in test_naion448_vectors.h.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cutest/cutest.h"
#include "../ccl.h"

#include "test_naion448_vectors.h"

/* ------------------------------------------------------------------------- */
/* helpers                                                                   */
/* ------------------------------------------------------------------------- */

static int hex1(const char *h, uint8_t *out, size_t n) {
    size_t i;
    if (strlen(h) != 2U * n) {
        return -1;
    }
    for (i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(h + 2U * i, "%2x", &v) != 1) {
            return -1;
        }
        out[i] = (uint8_t) v;
    }
    return 0;
}

static void tohex(char *dst, const uint8_t *src, size_t n) {
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        dst[2U * i] = digits[src[i] >> 4];
        dst[2U * i + 1] = digits[src[i] & 15U];
    }
    dst[2U * n] = 0;
}

static void assert_bytes(CuTest *tc, const uint8_t *expected,
                         const uint8_t *actual, size_t n) {
    static char e[2048], a[2048];
    tohex(e, expected, n);
    tohex(a, actual, n);
    CuAssertStrEquals(tc, e, a);
}

/* Deterministic random stream: SHAKE256 over an 8-byte counter. */
static void prng(uint8_t *out, size_t n, uint64_t counter) {
    size_t done = 0;
    while (done < n) {
        uint8_t ctr[8], tmp[136];
        size_t take = n - done;
        int i;
        for (i = 0; i < 8; i++) {
            ctr[i] = (uint8_t) (counter >> (8U * i));
        }
        naion448_shake256(tmp, sizeof(tmp), ctr, sizeof(ctr));
        if (take > sizeof(tmp)) {
            take = sizeof(tmp);
        }
        memcpy(out + done, tmp, take);
        done += take;
        counter++;
    }
}

/* Random provider for the tests: a fixed 0x5A filler (mirrors the naion
 * cross-language vector convention). */
static void test_random_provider(void *const buf, const size_t size) {
    memset(buf, 0x5A, size);
}

/* ------------------------------------------------------------------------- */
/* SHAKE256 (FIPS 202)                                                       */
/* ------------------------------------------------------------------------- */

static const uint8_t shake256_input100[100] = {
    0x03, 0x0a, 0x11, 0x18, 0x1f, 0x26, 0x2d, 0x34, 0x3b, 0x42,
    0x49, 0x50, 0x57, 0x5e, 0x65, 0x6c, 0x73, 0x7a, 0x81, 0x88,
    0x8f, 0x96, 0x9d, 0xa4, 0xab, 0xb2, 0xb9, 0xc0, 0xc7, 0xce,
    0xd5, 0xdc, 0xe3, 0xea, 0xf1, 0xf8, 0xff, 0x06, 0x0d, 0x14,
    0x1b, 0x22, 0x29, 0x30, 0x37, 0x3e, 0x45, 0x4c, 0x53, 0x5a,
    0x61, 0x68, 0x6f, 0x76, 0x7d, 0x84, 0x8b, 0x92, 0x99, 0xa0,
    0xa7, 0xae, 0xb5, 0xbc, 0xc3, 0xca, 0xd1, 0xd8, 0xdf, 0xe6,
    0xed, 0xf4, 0xfb, 0x02, 0x09, 0x10, 0x17, 0x1e, 0x25, 0x2c,
    0x33, 0x3a, 0x41, 0x48, 0x4f, 0x56, 0x5d, 0x64, 0x6b, 0x72,
    0x79, 0x80, 0x87, 0x8e, 0x95, 0x9c, 0xa3, 0xaa, 0xb1, 0xb8
};

static void test_naion448_shake256(CuTest *tc) {
    static const struct {
        size_t outlen;
        const char *expected;
    } kat[] = {
        { 1,
          "b9" },
        { 135,
          "b91fda501837b0eeeb88b213512083fe16524293c86f7e461e9ce274b760c018"
          "08fdbedaf20f48ba555f6d9a5e57062c2b610336e0f5e7767220c4d4eef831cd"
          "0e7966e232548efa4b46199073b64f29cc438fae66ee3caddd108e729aa28505"
          "f9621c2cf52e8e72b4ba74764b1bf86110bf70f7c2a41bf774c0a5280d2e14aa"
          "efc20d45b09095" },
        { 136,
          "b91fda501837b0eeeb88b213512083fe16524293c86f7e461e9ce274b760c018"
          "08fdbedaf20f48ba555f6d9a5e57062c2b610336e0f5e7767220c4d4eef831cd"
          "0e7966e232548efa4b46199073b64f29cc438fae66ee3caddd108e729aa28505"
          "f9621c2cf52e8e72b4ba74764b1bf86110bf70f7c2a41bf774c0a5280d2e14aa"
          "efc20d45b09095c1" },
        { 137,
          "b91fda501837b0eeeb88b213512083fe16524293c86f7e461e9ce274b760c018"
          "08fdbedaf20f48ba555f6d9a5e57062c2b610336e0f5e7767220c4d4eef831cd"
          "0e7966e232548efa4b46199073b64f29cc438fae66ee3caddd108e729aa28505"
          "f9621c2cf52e8e72b4ba74764b1bf86110bf70f7c2a41bf774c0a5280d2e14aa"
          "efc20d45b09095c1c1" },
        { 512,
          "b91fda501837b0eeeb88b213512083fe16524293c86f7e461e9ce274b760c018"
          "08fdbedaf20f48ba555f6d9a5e57062c2b610336e0f5e7767220c4d4eef831cd"
          "0e7966e232548efa4b46199073b64f29cc438fae66ee3caddd108e729aa28505"
          "f9621c2cf52e8e72b4ba74764b1bf86110bf70f7c2a41bf774c0a5280d2e14aa"
          "efc20d45b09095c1c160ba71038f09ba4595a2b065cdd9746819a9e1830ae620"
          "d20b88fe48882c14facdb64b46ab52837aff82c3ec2d15887bc2d5bf5745e6ee"
          "079ffd4500a420bf856cfbf75df356d5b5268124440bb8731570211a79436408"
          "8a251b6b859108b7737e8f8e1ad79bbef8a4da3ccfbde9e6c94e273c0b951092"
          "fff5b270905c5c0c833a4e01d040f5a20195a8fec31c281957c2bb3fdf3d0488"
          "2ae671486675066f92d220e70b4c0d1d209cbca41f8f15092dffb21f8bf49760"
          "0261877800fd5b45a38caf265f74fe94258f19ffc92fc9085e3d6677a3f62f34"
          "c62efce2632ee28e123191565503422b21882f6a877d66d6352389a5fc7b1e88"
          "73658022af60637d4bfdcad23e40b7ee35cfc519b2d9b3fce077ba790da59c86"
          "4866c80984ee039ff56fed07e44d0c75821c272a64a5e1751cb7b6bb354d2819"
          "7b4fae3298741c85ab8550cae28560bb99162608071fd85225ee7e0c54cc9a31"
          "e99fbb49cbc968284f1df13a065c15667aaca2ef5bccab301c9e1c73a3071018" }
    };
    size_t i;

    /* Output lengths around the 136-byte rate boundary plus a long run. */
    for (i = 0; i < sizeof(kat) / sizeof(kat[0]); i++) {
        uint8_t out[512];
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_shake256(out, kat[i].outlen,
                                            shake256_input100,
                                            sizeof(shake256_input100)));
        {
            static char hex[1025];
            tohex(hex, out, kat[i].outlen);
            CuAssertStrEquals(tc, kat[i].expected, hex);
        }
    }

    /* Known digest of the empty string. */
    {
        uint8_t out[64];
        static char hex[129];
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_shake256(out, sizeof(out), NULL, 0));
        tohex(hex, out, sizeof(out));
        CuAssertStrEquals(tc,
                          "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b5"
                          "0c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc82"
                          "1c49479ab48640292eacb3b7c4be",
                          hex);
    }

    /* Parameter checks. */
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_shake256(NULL, 1, shake256_input100, 1));
}

/* ------------------------------------------------------------------------- */
/* Ed448 (RFC 8032)                                                          */
/* ------------------------------------------------------------------------- */

static void test_naion448_ed448_vectors(CuTest *tc) {
    size_t i;
    const size_t count =
        sizeof(test_naion448_ed448_meta) / sizeof(test_naion448_ed448_meta[0]);

    for (i = 0; i < count; i++) {
        uint8_t pk[57], sig[114], sig2[114], msg[1023];
        naion448_keypair kp;
        const int len = test_naion448_ed448_meta[i][0];
        const int ctx = test_naion448_ed448_meta[i][1];

        CuAssertIntEquals(tc, 0,
                          hex1(test_naion448_vectors_ed448[4 * i + 0],
                               kp.secret_key, 57));
        CuAssertIntEquals(tc, 0,
                          hex1(test_naion448_vectors_ed448[4 * i + 1], pk, 57));
        CuAssertIntEquals(tc, 0,
                          hex1(test_naion448_vectors_ed448[4 * i + 2], sig, 114));
        CuAssertIntEquals(tc, 0,
                          hex1(test_naion448_vectors_ed448[4 * i + 3], msg,
                               (size_t) len));
        memcpy(kp.public_key, pk, 57);

        if (ctx) {
            /* This port signs contextless (dom4 x00); the with-context
             * vector must verify as invalid. */
            CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                              naion448_sign_verify(sig, pk, msg, (size_t) len));
            continue;
        }

        /* Deterministic signature from the RFC secret key. */
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign(sig2, &kp, msg, (size_t) len));
        assert_bytes(tc, sig, sig2, 114);

        /* Verification of the RFC signature. */
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign_verify(sig, pk, msg, (size_t) len));
    }
}

static void test_naion448_ed448_deterministic(CuTest *tc) {
    uint8_t seed[32], msg[16];
    naion448_keypair kp;
    uint8_t sig1[114], sig2[114];
    int i;

    prng(seed, sizeof(seed), 1);
    prng(msg, sizeof(msg), 2);
    CuAssertIntEquals(tc, NAION448_OK, naion448_sign_keypair(&kp, seed));
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_sign(sig1, &kp, msg, sizeof(msg)));
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_sign(sig2, &kp, msg, sizeof(msg)));
    CuAssertTrue(tc, memcmp(sig1, sig2, sizeof(sig1)) == 0);
    for (i = 0; i < 114; i++) {
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign_verify(sig1, kp.public_key, msg,
                                               sizeof(msg)));
    }
}

static void test_naion448_ed448_negative(CuTest *tc) {
    uint8_t seed[32], msg[8];
    naion448_keypair kp, other;
    uint8_t sig[114], bad[114];
    size_t i;

    prng(seed, sizeof(seed), 3);
    prng(msg, sizeof(msg), 4);
    CuAssertIntEquals(tc, NAION448_OK, naion448_sign_keypair(&kp, seed));
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_sign(sig, &kp, msg, sizeof(msg)));

    /* Tamper every byte of the signature and of the message. */
    for (i = 0; i < 114; i++) {
        memcpy(bad, sig, 114);
        bad[i] ^= 0x01;
        CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                          naion448_sign_verify(bad, kp.public_key, msg,
                                               sizeof(msg)));
    }
    for (i = 0; i < 8; i++) {
        uint8_t badmsg[8];
        memcpy(badmsg, msg, 8);
        badmsg[i] ^= 0x01;
        CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                          naion448_sign_verify(sig, kp.public_key, badmsg,
                                               sizeof(badmsg)));
    }

    /* Wrong public key. */
    prng(seed, sizeof(seed), 5);
    CuAssertIntEquals(tc, NAION448_OK, naion448_sign_keypair(&other, seed));
    CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                      naion448_sign_verify(sig, other.public_key, msg,
                                           sizeof(msg)));
}

/* S < L bound: signatures with a non-canonical S part must fail. */
static void test_naion448_ed448_s_bound(CuTest *tc) {
    uint8_t seed[32], msg[8];
    naion448_keypair kp;
    uint8_t sig[114];

    prng(seed, sizeof(seed), 7);
    prng(msg, sizeof(msg), 8);
    CuAssertIntEquals(tc, NAION448_OK, naion448_sign_keypair(&kp, seed));
    CuAssertIntEquals(tc, NAION448_OK, naion448_sign(sig, &kp, msg, 8));

    /* S = L exactly (little-endian): rejected because S must be < L. */
    CuAssertIntEquals(tc, 0, hex1(
        "f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7cffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffff3f00",
        sig + 57, 57));
    CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                      naion448_sign_verify(sig, kp.public_key, msg, 8));

    /* S = L - 1: canonical but not the real signature; rejected by the
     * verification equation (same error code). */
    sig[57] ^= 0x01;
    CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                      naion448_sign_verify(sig, kp.public_key, msg, 8));

    /* S = 2^446 (one bit above the order's magnitude): rejected. */
    memset(sig + 57, 0, 57);
    sig[57 + 55] = 0x40;
    CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                      naion448_sign_verify(sig, kp.public_key, msg, 8));
}

/* Non-canonical / invalid public keys and R points must be rejected. */
static void test_naion448_ed448_bad_points(CuTest *tc) {
    uint8_t seed[32], msg[4];
    naion448_keypair kp;
    uint8_t sig[114];
    uint8_t bad_pk[57];
    size_t i;

    prng(seed, sizeof(seed), 9);
    memcpy(msg, "pt", 2);
    CuAssertIntEquals(tc, NAION448_OK, naion448_sign_keypair(&kp, seed));
    CuAssertIntEquals(tc, NAION448_OK, naion448_sign(sig, &kp, msg, 2));

    /* p = 2^448 - 2^224 - 1: a public key >= p is non-canonical. */
    {
        /* p + 1 = 2^448 - 2^224, little-endian */
        static const char *p_plus_1 =
            "00000000000000000000000000000000000000000000000000000000"
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff00";
        CuAssertIntEquals(tc, 0, hex1(p_plus_1, bad_pk, 57));
        CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                          naion448_sign_verify(sig, bad_pk, msg, 2));
    }

    /* A y coordinate that is not on the curve (x^2 is a non-square):
     * y = 11, with either sign bit. */
    {
        memset(bad_pk, 0, 57);
        bad_pk[0] = 11;
        CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                          naion448_sign_verify(sig, bad_pk, msg, 2));
        bad_pk[56] = 0x80;
        CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                          naion448_sign_verify(sig, bad_pk, msg, 2));
    }

    /* All-zero public key encodes the valid order-2 point (x=1, y=0), so
     * it decodes fine; the signature equation still fails. */
    memset(bad_pk, 0, 57);
    CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                      naion448_sign_verify(sig, bad_pk, msg, 2));

    /* Tamper the R part (first 57 bytes of the signature): every flip must
     * fail; flips that keep R canonical fail the equation, flips that
     * break canonicity fail decoding. */
    for (i = 0; i < 57; i++) {
        uint8_t bad_sig[114];
        memcpy(bad_sig, sig, 114);
        bad_sig[i] ^= 0x80;
        CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                          naion448_sign_verify(bad_sig, kp.public_key, msg, 2));
    }

    /* An off-curve y (11) is rejected by pk_to_x448 as well.  (The
     * all-zero key decodes to the valid order-2 point, so it is not
     * usable for this negative case.) */
    memset(bad_pk, 0, 57);
    bad_pk[0] = 11;
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_KEY,
                      naion448_sign_pk_to_x448(bad_pk, bad_pk));
}

/* ------------------------------------------------------------------------- */
/* X448 (RFC 7748)                                                           */
/* ------------------------------------------------------------------------- */

static void test_naion448_x448_vectors(CuTest *tc) {
    size_t i;
    const size_t count =
        sizeof(test_naion448_x448_vec) / sizeof(test_naion448_x448_vec[0]);

    for (i = 0; i < count; i++) {
        uint8_t sk[56], u[56], out[56], expected[56];
        CuAssertIntEquals(tc, 0, hex1(test_naion448_x448_vec[i][0], sk, 56));
        CuAssertIntEquals(tc, 0, hex1(test_naion448_x448_vec[i][1], u, 56));
        CuAssertIntEquals(tc, 0, hex1(test_naion448_x448_vec[i][2], expected, 56));
        CuAssertIntEquals(tc, NAION448_OK, naion448_x448(out, sk, u));
        assert_bytes(tc, expected, out, 56);
    }
}

static void test_naion448_x448_iteration(CuTest *tc) {
    uint8_t k[56], u[56], r[56], expected[56];

    memset(u, 0, 56);
    u[0] = 5;
    memset(k, 0, 56);
    k[0] = 5;

    /* One iteration. */
    CuAssertIntEquals(tc, NAION448_OK, naion448_x448(r, k, u));
    CuAssertIntEquals(tc, 0, hex1(test_naion448_x448_iter_1, expected, 56));
    assert_bytes(tc, expected, r, 56);
    {
        uint8_t tmp[56];
        memcpy(tmp, u, 56);   /* u = old k; k = result */
        memcpy(u, k, 56);
        memcpy(k, r, 56);
        (void) tmp;
    }

    /* Iterate to 1000. */
    {
        int iter;
        for (iter = 2; iter <= 1000; iter++) {
            uint8_t r2[56], old_k[56];
            memcpy(old_k, k, 56);
            CuAssertIntEquals(tc, NAION448_OK, naion448_x448(r2, k, u));
            memcpy(u, old_k, 56);
            memcpy(k, r2, 56);
        }
        CuAssertIntEquals(tc, 0, hex1(test_naion448_x448_iter_1000, expected, 56));
        assert_bytes(tc, expected, k, 56);
    }
}

static void test_naion448_x448_negative(CuTest *tc) {
    uint8_t sk[56], u_canonical[56], u_noncanonical[56], out1[56], out2[56];

    prng(sk, 56, 21);

    /* u = 5 canonical vs u = 5 + p non-canonical: same result. */
    memset(u_canonical, 0, 56);
    u_canonical[0] = 5;
    CuAssertIntEquals(tc, 0, hex1(
        "04000000000000000000000000000000000000000000000000000000"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        u_noncanonical, 56));
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_x448(out1, sk, u_canonical));
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_x448(out2, sk, u_noncanonical));
    assert_bytes(tc, out1, out2, 56);

    /* u = 0 (low-order point): all-zero shared secret is rejected. */
    memset(u_canonical, 0, 56);
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_KEY,
                      naion448_x448(out1, sk, u_canonical));

    /* NULL parameters. */
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_x448(NULL, sk, u_canonical));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_x448(out1, NULL, u_canonical));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_x448(out1, sk, NULL));
}

/* ------------------------------------------------------------------------- */
/* Key conversions                                                           */
/* ------------------------------------------------------------------------- */

static void test_naion448_key_conversion(CuTest *tc) {
    uint8_t seed[32], xsk[56], xpk_from_sk[56], xpk[56], base5[56];
    naion448_keypair kp;
    int i;

    memset(base5, 0, 56);
    base5[0] = 5;

    for (i = 0; i < 1000; i++) {
        prng(seed, sizeof(seed), (uint64_t) 1000 + (uint64_t) i);
        CuAssertIntEquals(tc, NAION448_OK, naion448_sign_keypair(&kp, seed));
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign_sk_to_x448(xsk, kp.secret_key));
        CuAssertIntEquals(tc, NAION448_OK, naion448_x448(xpk_from_sk, xsk, base5));
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign_pk_to_x448(xpk, kp.public_key));
        if (memcmp(xpk, xpk_from_sk, 56) != 0) {
            char e[113], a[113];
            tohex(e, xpk, 56);
            tohex(a, xpk_from_sk, 56);
            CuFail(tc, "pk/sk conversion mismatch");
            (void) e;
            (void) a;
            break;
        }
    }
}

static void test_naion448_key_conversion_negative(CuTest *tc) {
    uint8_t xpk[56], bad[57];

    /* Not a canonical encoding: y >= p. */
    CuAssertIntEquals(tc, 0, hex1(
        "00000000000000000000000000000000000000000000000000000000"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff00",
        bad, 57));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_KEY,
                      naion448_sign_pk_to_x448(xpk, bad));

    /* Not a curve point: y = 11 gives a non-square x^2. */
    memset(bad, 0, 57);
    bad[0] = 11;
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_KEY,
                      naion448_sign_pk_to_x448(xpk, bad));

    /* NULL checks. */
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_sign_pk_to_x448(NULL, bad));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_sign_pk_to_x448(xpk, NULL));
}

/* ------------------------------------------------------------------------- */
/* Parameter checks                                                          */
/* ------------------------------------------------------------------------- */

static void test_naion448_arguments(CuTest *tc) {
    naion448_keypair kp;
    uint8_t buf[114], seed[32];

    prng(seed, sizeof(seed), 30);

    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_sign_keypair(NULL, seed));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_sign_keypair(&kp, NULL));

    CuAssertIntEquals(tc, NAION448_OK, naion448_sign_keypair(&kp, seed));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_sign(NULL, &kp, seed, 4));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_sign(buf, NULL, seed, 4));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_sign(buf, &kp, NULL, 4));
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_sign(buf, &kp, NULL, 0));

    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_sign_verify(NULL, kp.public_key, seed, 4));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_sign_verify(buf, NULL, seed, 4));

    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_sign_sk_to_x448(NULL, kp.secret_key));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                      naion448_sign_sk_to_x448(buf, NULL));

    /* x448_keypair: with the fixed 0x5A provider the public key must be
     * the ladder over the (clamped) all-0x5A secret key.  The
     * ERR_RANDOM_PROVIDER path is defensive only: naion_get_random_provider
     * always falls back to the system provider. */
    {
        uint8_t xsk[56], xpk[56], xpk2[56], base5[56];
        naion_random_provider_fn saved = naion_get_random_provider();
        naion_set_random_provider(test_random_provider);
        CuAssertIntEquals(tc, NAION448_OK, naion448_x448_keypair(xpk, xsk));
        naion_set_random_provider(saved);
        memset(base5, 0, 56);
        base5[0] = 5;
        CuAssertIntEquals(tc, NAION448_OK, naion448_x448(xpk2, xsk, base5));
        assert_bytes(tc, xpk, xpk2, 56);
        CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                          naion448_x448_keypair(NULL, xsk));
        CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                          naion448_x448_keypair(xpk, NULL));
    }
}

/* ------------------------------------------------------------------------- */
/* Suite                                                                     */
/* ------------------------------------------------------------------------- */

CuSuite *TestNaion448Suite(void) {
    CuSuite *suite = CuSuiteNew();

    SUITE_ADD_TEST(suite, test_naion448_shake256);
    SUITE_ADD_TEST(suite, test_naion448_ed448_vectors);
    SUITE_ADD_TEST(suite, test_naion448_ed448_deterministic);
    SUITE_ADD_TEST(suite, test_naion448_ed448_negative);
    SUITE_ADD_TEST(suite, test_naion448_ed448_s_bound);
    SUITE_ADD_TEST(suite, test_naion448_ed448_bad_points);
    SUITE_ADD_TEST(suite, test_naion448_x448_vectors);
    SUITE_ADD_TEST(suite, test_naion448_x448_iteration);
    SUITE_ADD_TEST(suite, test_naion448_x448_negative);
    SUITE_ADD_TEST(suite, test_naion448_key_conversion);
    SUITE_ADD_TEST(suite, test_naion448_key_conversion_negative);
    SUITE_ADD_TEST(suite, test_naion448_arguments);

    return suite;
}
