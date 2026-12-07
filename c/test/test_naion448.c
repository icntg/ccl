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

static void test_naion448_ed448_sk_to_keypair(CuTest *tc) {
    /* RFC 8032 7.4 vector 1: the secret key stored in a PKCS#8 file must
     * derive the RFC public key and reproduce the RFC signature. */
    {
        uint8_t sk[57], pk[57], sig[114], msg[1023], got[114];
        naion448_keypair kp;
        const int len = test_naion448_ed448_meta[0][0];
        CuAssertIntEquals(tc, 0,
                          hex1(test_naion448_vectors_ed448[0], sk, 57));
        CuAssertIntEquals(tc, 0,
                          hex1(test_naion448_vectors_ed448[1], pk, 57));
        CuAssertIntEquals(tc, 0,
                          hex1(test_naion448_vectors_ed448[2], sig, 114));
        CuAssertIntEquals(tc, 0,
                          hex1(test_naion448_vectors_ed448[3], msg,
                               (size_t) len));
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign_sk_to_keypair(&kp, sk));
        assert_bytes(tc, pk, kp.public_key, 57);
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign(got, &kp, msg, (size_t) len));
        assert_bytes(tc, sig, got, 114);
    }

    /* The OpenSSL interoperability key of plan07 appendix B: the secret key
     * is SHAKE256(SHA-256("cpl-cert-vectors/ed448/root"))[0..57), the
     * message is the literal 22 octets "header_b64.payload_b64".  Both the
     * public key and the signature match OpenSSL byte for byte. */
    {
        static const char *sk_hex =
            "ea9e1d2b3a089a025270442cf3a774e74de8dde4a36ef0ec4e3f8c8b0ae84b"
            "0d4e2979e95d7a51ee5ac800d515c53f7a691c2ab1babff6cfb7";
        static const char *pk_hex =
            "054df38d34042e0356e3da886949f354b9a0d684d4028908d652480bdbeeeab"
            "76f88eb0cb3a6d83f11b6ad2b5d8104ac9157199a6567538e80";
        static const char *sig_hex =
            "49c932ea644274e691aaebe689fdd87fdd657f8110e8c8dca49761603ac3d3a0"
            "936833aca61a3ce829d51e157e0952eca8ec41387666ac4c80"
            "e086ed88dd2603da7eeb963d141c9d89143ea0c8367b8784f8cfdf4bf62ddc88"
            "c144bee91cea30b172bb7fe855a07e99f089017abce9c53700";
        uint8_t sk[57], pk[57], sig[114], got[114];
        naion448_keypair kp;
        CuAssertIntEquals(tc, 0, hex1(sk_hex, sk, 57));
        CuAssertIntEquals(tc, 0, hex1(pk_hex, pk, 57));
        CuAssertIntEquals(tc, 0, hex1(sig_hex, sig, 114));
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign_sk_to_keypair(&kp, sk));
        assert_bytes(tc, pk, kp.public_key, 57);
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign(got, &kp,
                                        (const uint8_t *) "header_b64.payload_b64",
                                        22));
        assert_bytes(tc, sig, got, 114);
    }

    /* 1000 random seeds: deriving from the stored secret key must round-trip
     * to the same public key. */
    {
        naion448_keypair kp, kp2;
        uint8_t seed[32];
        int i;
        for (i = 0; i < 1000; i++) {
            prng(seed, sizeof(seed), 9000 + (uint64_t) i);
            CuAssertIntEquals(tc, NAION448_OK, naion448_sign_keypair(&kp, seed));
            CuAssertIntEquals(tc, NAION448_OK,
                              naion448_sign_sk_to_keypair(&kp2, kp.secret_key));
            CuAssertTrue(tc, memcmp(kp.public_key, kp2.public_key, 57) == 0);
        }
    }

    /* NULL arguments. */
    {
        naion448_keypair kp;
        uint8_t sk[57];
        prng(sk, sizeof(sk), 9999);
        CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                          naion448_sign_sk_to_keypair(NULL, sk));
        CuAssertIntEquals(tc, NAION448_ERR_INVALID_ARGUMENT,
                          naion448_sign_sk_to_keypair(&kp, NULL));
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

    /* All-zero public key encodes the valid order-4 point (x=1, y=0); its
     * double (0, -1) is the order-2 point.  It decodes fine; the signature
     * equation still fails. */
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
     * all-zero key decodes to the valid order-4 point, so it is not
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
/* CSM (curve448 variant of the Layer 3-5 engines)                           */
/* ------------------------------------------------------------------------- */

static uint8_t csm_seed_a[32];  /* 0x01 x 32, client */
static uint8_t csm_seed_b[32];  /* 0x02 x 32, server */
static uint8_t csm_seed_ca[32]; /* 0x03 x 32, CA */

static void csm_setup_seeds(void) {
    memset(csm_seed_a, 0x01, sizeof(csm_seed_a));
    memset(csm_seed_b, 0x02, sizeof(csm_seed_b));
    memset(csm_seed_ca, 0x03, sizeof(csm_seed_ca));
}

/* Build the deterministic test pair: client holds the server identity. */
static void csm_make_pair(CuTest *tc, naion448_csm_client *client, naion448_csm_server *server) {
    csm_setup_seeds();
    naion_set_random_provider(test_random_provider);
    CuAssertTrue(tc, naion448_csm_server_create(server, csm_seed_b) == NAION448_CSM_OK);
    CuAssertTrue(tc, naion448_csm_client_create(client, csm_seed_a,
                                                 server->ed_public_key) ==
                      NAION448_CSM_OK);
}

/* CA fixture: returns a CA key pair and writes CA-sign(server_ed_pk). */
static void csm_make_ca(CuTest *tc, naion448_keypair *ca, uint8_t casig[114]) {
    naion448_keypair server_kp;
    csm_setup_seeds();
    naion_set_random_provider(test_random_provider);
    CuAssertTrue(tc, naion448_sign_keypair(ca, csm_seed_ca) == NAION448_OK);
    CuAssertTrue(tc, naion448_sign_keypair(&server_kp, csm_seed_b) == NAION448_OK);
    CuAssertTrue(tc, naion448_sign(casig, ca, server_kp.public_key,
                                    naion448_sign_PUBLICKEYBYTES) == NAION448_OK);
}

static void test_naion448_csm_create_wipe(CuTest *tc) {
    naion448_csm_client client;
    naion448_csm_server server;
    int i;

    csm_make_pair(tc, &client, &server);
    for (i = 0; i < 32; i++) {
        CuAssertIntEquals(tc, 0x01, client.ed_seed[i]);
        CuAssertIntEquals(tc, 0x02, server.ed_seed[i]);
    }
    CuAssertTrue(tc, !server.client_public_key_initialized);
    CuAssertIntEquals(tc, NAION448_CSM_ERR_INVALID_ARGUMENT,
                      naion448_csm_client_create(NULL, csm_seed_a,
                                                 server.ed_public_key));
    CuAssertIntEquals(tc, NAION448_CSM_ERR_INVALID_ARGUMENT,
                      naion448_csm_client_create(&client, NULL,
                                                 server.ed_public_key));
    CuAssertIntEquals(tc, NAION448_CSM_ERR_INVALID_ARGUMENT,
                      naion448_csm_client_create(&client, csm_seed_a, NULL));
    CuAssertIntEquals(tc, NAION448_CSM_ERR_INVALID_ARGUMENT,
                      naion448_csm_server_create(NULL, csm_seed_b));

    naion448_csm_client_wipe(&client);
    naion448_csm_server_wipe(&server);
    for (i = 0; i < 32; i++) {
        CuAssertIntEquals(tc, 0, client.ed_seed[i]);
        CuAssertIntEquals(tc, 0, server.ed_seed[i]);
    }
    naion448_csm_client_wipe(NULL);
    naion448_csm_server_wipe(NULL);
    (void) i;
}

static void test_naion448_csm_roundtrip(CuTest *tc) {
    naion448_csm_client client;
    naion448_csm_server server;
    uint8_t pkt[1024], out[1024], msg[16];
    size_t plen = 0, olen = 0;
    int i;

    csm_make_pair(tc, &client, &server);
    for (i = 0; i < 16; i++) {
        msg[i] = (uint8_t) i;
    }
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_encrypt(&client, msg, sizeof(msg), pkt,
                                                  sizeof(pkt), &plen));
    CuAssertIntEquals(tc, (int) naion448_csm_client_encrypt_size(16), (int) plen);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_server_decrypt(&server, pkt, plen, out,
                                                  sizeof(out), &olen));
    CuAssertIntEquals(tc, 16, (int) olen);
    CuAssertTrue(tc, memcmp(msg, out, 16) == 0);
    CuAssertTrue(tc, server.client_public_key_initialized);

    /* server -> client */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_server_encrypt(&server, msg, sizeof(msg), pkt,
                                                  sizeof(pkt), &plen));
    CuAssertIntEquals(tc, (int) naion448_csm_server_encrypt_size(16), (int) plen);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_decrypt(&client, pkt, plen, out,
                                                  sizeof(out), &olen));
    CuAssertIntEquals(tc, 16, (int) olen);
    CuAssertTrue(tc, memcmp(msg, out, 16) == 0);

    /* Empty payload is refused. */
    CuAssertIntEquals(tc, NAION448_CSM_ERR_NO_DATA,
                      naion448_csm_client_encrypt(&client, msg, 0, pkt,
                                                  sizeof(pkt), &plen));
    CuAssertIntEquals(tc, 0, (int) plen);
}

static void test_naion448_csm_nonce_modes(CuTest *tc) {
    naion448_csm_client client;
    naion448_csm_server server;
    uint8_t pkt[1024], out[1024], msg[8];
    size_t plen = 0, olen = 0;
    int mode;

    csm_make_pair(tc, &client, &server);
    memset(msg, 0xAB, sizeof(msg));
    for (mode = 0; mode <= 1; mode++) {
        CuAssertIntEquals(tc, NAION448_CSM_OK,
                          naion448_csm_client_encrypt_ex(&client, msg, sizeof(msg),
                                                         pkt, sizeof(pkt), &plen, mode));
        CuAssertIntEquals(tc, (int) naion448_csm_client_encrypt_size_ex(8, mode),
                          (int) plen);
        CuAssertIntEquals(tc, NAION448_CSM_OK,
                          naion448_csm_server_decrypt_ex(&server, pkt, plen, out,
                                                         sizeof(out), &olen, mode));
        CuAssertTrue(tc, olen == 8 && memcmp(msg, out, 8) == 0);
    }

    /* Mode mismatch must fail in both directions.  A derived packet is too
     * short for random mode (-1); a random packet opened in derived mode
     * fails the AEAD (-3). */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_encrypt_ex(&client, msg, 8, pkt,
                                                     sizeof(pkt), &plen,
                                                     NAION448_CSM_NONCE_DERIVED));
    CuAssertTrue(tc, naion448_csm_server_decrypt_ex(&server, pkt, plen, out,
                                                    sizeof(out), &olen,
                                                    NAION448_CSM_NONCE_RANDOM) !=
                 NAION448_CSM_OK);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_encrypt_ex(&client, msg, 8, pkt,
                                                     sizeof(pkt), &plen,
                                                     NAION448_CSM_NONCE_RANDOM));
    CuAssertTrue(tc, naion448_csm_server_decrypt_ex(&server, pkt, plen, out,
                                                    sizeof(out), &olen,
                                                    NAION448_CSM_NONCE_DERIVED) !=
                 NAION448_CSM_OK);
}

static void test_naion448_csm_tamper(CuTest *tc) {
    naion448_csm_client client;
    naion448_csm_server server;
    uint8_t pkt[1024], out[1024], msg[8];
    uint8_t copy[1024];
    size_t plen = 0, olen = 0;
    size_t i;

    csm_make_pair(tc, &client, &server);
    memset(msg, 0x11, sizeof(msg));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_encrypt(&client, msg, sizeof(msg), pkt,
                                                  sizeof(pkt), &plen));

    /* Every single-byte flip must fail: flips in the signature fail the
     * Ed448 check, flips in the body fail the AEAD or the signature. */
    for (i = 0; i < plen; i++) {
        int b;
        for (b = 0; b < 8; b++) {
            memcpy(copy, pkt, plen);
            copy[i] ^= (uint8_t) (1 << b);
            CuAssertTrue(tc, naion448_csm_server_decrypt(&server, copy, plen, out,
                                                         sizeof(out), &olen) !=
                         NAION448_CSM_OK);
        }
    }

    /* Truncation must fail. */
    for (i = 0; i < plen; i++) {
        CuAssertTrue(tc, naion448_csm_server_decrypt(&server, pkt, i, out,
                                                     sizeof(out), &olen) !=
                     NAION448_CSM_OK);
    }
}

static void test_naion448_csm_sizes_and_budget(CuTest *tc) {
    /* Plan 6.2: overhead 186/210, max client payload 781/757, server 838/814. */
    CuAssertIntEquals(tc, 186, (int) NAION448_CSM_COMPACT_PACKET_OVERHEAD);
    CuAssertIntEquals(tc, 210, (int) NAION448_CSM_PACKET_OVERHEAD);
    CuAssertIntEquals(tc, 781,
                      (int) NAION448_CSM_COMPACT_MAX_CLIENT_PAYLOAD_BYTES);
    CuAssertIntEquals(tc, 757, (int) NAION448_CSM_MAX_CLIENT_PAYLOAD_BYTES);
    CuAssertIntEquals(tc, 838,
                      (int) NAION448_CSM_COMPACT_MAX_SERVER_PAYLOAD_BYTES);
    CuAssertIntEquals(tc, 814, (int) NAION448_CSM_MAX_SERVER_PAYLOAD_BYTES);
    CuAssertIntEquals(tc, 171, (int) NAION448_CSM_CA_CERT_BYTES);
    CuAssertIntEquals(tc, 227, (int) NAION448_CSM_SESS_CLIENT_HELLO_BYTES);
    CuAssertIntEquals(tc, 341, (int) NAION448_CSM_SESS_SERVER_RESPONSE_BYTES);
    CuAssertIntEquals(tc, 154, (int) NAION448_CSM_SESS_PACKET_OVERHEAD);
    CuAssertIntEquals(tc, 870,
                      (int) NAION448_CSM_SESS_MAX_CLIENT_PAYLOAD_BYTES);
}

static void test_naion448_csm_udp_budget(CuTest *tc) {
    naion448_csm_client client;
    naion448_csm_server server;
    uint8_t pkt[2048], out[2048];
    size_t plen = 0, olen = 0;
    size_t max = NAION448_CSM_COMPACT_MAX_CLIENT_PAYLOAD_BYTES;

    csm_make_pair(tc, &client, &server);
    /* Maximum payload fits exactly into a 1024-byte datagram. */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_encrypt(&client, out, max, pkt,
                                                  sizeof(pkt), &plen));
    CuAssertTrue(tc, plen <= NAION448_CSM_MAX_UDP_DATAGRAM_BYTES);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_server_decrypt(&server, pkt, plen, out,
                                                  sizeof(out), &olen));
    CuAssertTrue(tc, olen == max);

    /* One byte more exceeds the UDP budget (still encrypts, too long for UDP). */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_encrypt(&client, out, max + 1, pkt,
                                                  sizeof(pkt), &plen));
    CuAssertTrue(tc, plen > NAION448_CSM_MAX_UDP_DATAGRAM_BYTES);

    /* Buffer too small is refused. */
    CuAssertIntEquals(tc, NAION448_CSM_ERR_BUFFER_TOO_SMALL,
                      naion448_csm_client_encrypt(&client, out, 16, pkt,
                                                  naion448_csm_client_encrypt_size(16) - 1,
                                                  &plen));
}

static void test_naion448_csm_bad_identity(CuTest *tc) {
    naion448_csm_client client;
    naion448_csm_server server;
    uint8_t bad_pk[57];
    uint8_t pkt[1024], msg[8];
    size_t plen = 0;

    csm_setup_seeds();
    naion_set_random_provider(test_random_provider);

    /* A client pointed at a non-Ed448 point cannot encrypt. */
    memset(bad_pk, 0, 57);
    bad_pk[0] = 11;   /* off-curve y */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_server_create(&server, csm_seed_b));
    /* create only stores the server key; the point check happens when the
     * key is first used, so encrypt fails with a crypto error. */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_create(&client, csm_seed_a, bad_pk));
    CuAssertIntEquals(tc, NAION448_CSM_ERR_CRYPTO,
                      naion448_csm_client_encrypt(&client, msg, sizeof(msg), pkt,
                                                  sizeof(pkt), &plen));

    /* A server that learnt an off-curve client key cannot encrypt back. */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_server_create(&server, csm_seed_b));
    memcpy(server.client_ed_public_key, bad_pk, 57);
    server.client_public_key_initialized = 1;
    CuAssertIntEquals(tc, NAION448_CSM_ERR_CRYPTO,
                      naion448_csm_server_encrypt(&server, msg, sizeof(msg), pkt,
                                                  sizeof(pkt), &plen));
}

static void test_naion448_csm_state_errors(CuTest *tc) {
    naion448_csm_client client;
    naion448_csm_server server;
    uint8_t pkt[1024], msg[8];
    size_t plen = 0;

    csm_make_pair(tc, &client, &server);
    /* Server cannot encrypt before learning the client key. */
    CuAssertIntEquals(tc, NAION448_CSM_ERR_STATE,
                      naion448_csm_server_encrypt(&server, msg, sizeof(msg), pkt,
                                                  sizeof(pkt), &plen));
    /* NULL parameters. */
    CuAssertIntEquals(tc, NAION448_CSM_ERR_INVALID_ARGUMENT,
                      naion448_csm_client_encrypt(NULL, msg, 8, pkt, sizeof(pkt),
                                                  &plen));
    CuAssertIntEquals(tc, NAION448_CSM_ERR_INVALID_ARGUMENT,
                      naion448_csm_client_encrypt(&client, NULL, 8, pkt,
                                                  sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAION448_CSM_ERR_INVALID_ARGUMENT,
                      naion448_csm_client_encrypt(&client, msg, 8, pkt,
                                                  sizeof(pkt), NULL));
    CuAssertIntEquals(tc, NAION448_CSM_ERR_INVALID_ARGUMENT,
                      naion448_csm_server_decrypt(NULL, pkt, 100, pkt, 100, &plen));
}

/* ----- CSM-CA ----- */

static void test_naion448_csm_ca_flow(CuTest *tc) {
    naion448_keypair ca;
    naion448_csm_ca_client client;
    naion448_csm_ca_server server;
    uint8_t casig[114], m1[256], pkt[1024], out[1024], msg[12];
    size_t mlen = 0, plen = 0, olen = 0;

    csm_make_ca(tc, &ca, casig);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_server_create(&server, csm_seed_b, casig));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_client_create(&client, csm_seed_a,
                                                    ca.public_key));
    CuAssertTrue(tc, !client.server_key_verified);

    CuAssertIntEquals(tc, 171,
                      (int) naion448_csm_ca_handshake_response_size());
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_handshake_response(&server, m1, sizeof(m1),
                                                         &mlen));
    CuAssertIntEquals(tc, 171, (int) mlen);

    /* Wrong certificate length is refused. */
    CuAssertIntEquals(tc, NAION448_CSM_ERR_INVALID_ARGUMENT,
                      naion448_csm_ca_handshake_verify(&client, m1, mlen - 1));
    CuAssertIntEquals(tc, NAION448_CSM_ERR_INVALID_ARGUMENT,
                      naion448_csm_ca_handshake_verify(&client, m1, mlen + 1));

    /* A tampered certificate is refused. */
    {
        uint8_t bad[256];
        size_t i;
        memcpy(bad, m1, mlen);
        bad[0] ^= 0x01;
        CuAssertIntEquals(tc, NAION448_CSM_ERR_VERIFY_FAILED,
                          naion448_csm_ca_handshake_verify(&client, bad, mlen));
        for (i = 0; i < mlen; i++) {
            memcpy(bad, m1, mlen);
            bad[i] ^= 0x80;
            if (naion448_csm_ca_handshake_verify(&client, bad, mlen) !=
                NAION448_CSM_ERR_VERIFY_FAILED) {
                CuFail(tc, "tampered CA cert accepted");
            }
        }
    }

    /* The wrong CA key rejects the honest certificate. */
    {
        naion448_csm_ca_client other;
        naion448_keypair not_ca;
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign_keypair(&not_ca, csm_seed_a));
        CuAssertIntEquals(tc, NAION448_CSM_OK,
                          naion448_csm_ca_client_create(&other, csm_seed_a,
                                                        not_ca.public_key));
        CuAssertIntEquals(tc, NAION448_CSM_ERR_VERIFY_FAILED,
                          naion448_csm_ca_handshake_verify(&other, m1, mlen));
    }

    /* Encrypt before the handshake is refused. */
    CuAssertIntEquals(tc, NAION448_CSM_ERR_STATE,
                      naion448_csm_ca_client_encrypt(&client, (const uint8_t *) "x",
                                                     1, pkt, sizeof(pkt), &plen));

    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_handshake_verify(&client, m1, mlen));
    CuAssertTrue(tc, client.server_key_verified);

    /* Full CA roundtrip. */
    memset(msg, 0x44, sizeof(msg));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_client_encrypt(&client, msg, sizeof(msg),
                                                     pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_server_decrypt(&server, pkt, plen, out,
                                                     sizeof(out), &olen));
    CuAssertTrue(tc, olen == 12 && memcmp(msg, out, 12) == 0);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_server_encrypt(&server, msg, sizeof(msg),
                                                     pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_client_decrypt(&client, pkt, plen, out,
                                                     sizeof(out), &olen));
    CuAssertTrue(tc, olen == 12 && memcmp(msg, out, 12) == 0);
}

/* ----- CSM-SESSION ----- */

static void sess_make_pair(CuTest *tc, naion448_csm_sess_client *client,
                           naion448_csm_sess_server *server) {
    naion448_keypair ca;
    uint8_t casig[114];
    csm_make_ca(tc, &ca, casig);
    CuAssertTrue(tc, naion448_csm_sess_server_create(server, csm_seed_b, casig) ==
                      NAION448_CSM_OK);
    CuAssertTrue(tc, naion448_csm_sess_client_create(client, csm_seed_a,
                                                      ca.public_key) ==
                      NAION448_CSM_OK);
}

static void sess_handshake(CuTest *tc, naion448_csm_sess_client *client,
                           naion448_csm_sess_server *server) {
    uint8_t hello[227], m1[341];
    size_t mlen = 0;
    CuAssertTrue(tc, naion448_csm_sess_client_hello(client, hello) ==
                      NAION448_CSM_OK);
    CuAssertTrue(tc, naion448_csm_sess_server_handshake(server, hello, m1,
                                                         sizeof(m1), &mlen) ==
                      NAION448_CSM_OK);
    CuAssertTrue(tc, mlen == 341);
    CuAssertTrue(tc, naion448_csm_sess_client_finish(client, m1, mlen) ==
                      NAION448_CSM_OK);
}

static void test_naion448_csm_sess_flow(CuTest *tc) {
    naion448_csm_sess_client client;
    naion448_csm_sess_server server;
    uint8_t pkt[1024], out[1024], msg[16];
    size_t plen = 0, olen = 0;
    int i;

    sess_make_pair(tc, &client, &server);
    CuAssertTrue(tc, !client.handshake_complete);
    CuAssertTrue(tc, !server.handshake_complete);

    /* Traffic before the handshake is refused. */
    memset(msg, 0x77, sizeof(msg));
    CuAssertIntEquals(tc, NAION448_CSM_ERR_STATE,
                      naion448_csm_sess_client_encrypt(&client, msg, sizeof(msg),
                                                       pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAION448_CSM_ERR_STATE,
                      naion448_csm_sess_client_decrypt(&client, pkt, 200, out,
                                                       sizeof(out), &olen));
    CuAssertIntEquals(tc, NAION448_CSM_ERR_STATE,
                      naion448_csm_sess_server_encrypt(&server, msg, sizeof(msg),
                                                       pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAION448_CSM_ERR_STATE,
                      naion448_csm_sess_server_decrypt(&server, pkt, 200, out,
                                                       sizeof(out), &olen));

    sess_handshake(tc, &client, &server);
    CuAssertTrue(tc, client.handshake_complete);
    CuAssertTrue(tc, server.handshake_complete);

    for (i = 0; i < 16; i++) {
        msg[i] = (uint8_t) (0xF0 ^ i);
    }
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_client_encrypt(&client, msg, sizeof(msg),
                                                       pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, (int) naion448_csm_sess_client_encrypt_size(16),
                      (int) plen);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_server_decrypt(&server, pkt, plen, out,
                                                       sizeof(out), &olen));
    CuAssertTrue(tc, olen == 16 && memcmp(msg, out, 16) == 0);

    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_server_encrypt(&server, msg, sizeof(msg),
                                                       pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_client_decrypt(&client, pkt, plen, out,
                                                       sizeof(out), &olen));
    CuAssertTrue(tc, olen == 16 && memcmp(msg, out, 16) == 0);

    /* Both sides derived the same session key. */
    CuAssertTrue(tc, memcmp(client.session_aead_key, server.session_aead_key,
                            sizeof(client.session_aead_key)) == 0);
}

static void test_naion448_csm_sess_rejects(CuTest *tc) {
    naion448_csm_sess_client client;
    naion448_csm_sess_server server;
    naion448_keypair ca;
    uint8_t casig[114], hello[227], m1[341], bad[341];
    size_t mlen = 0, i;

    sess_make_pair(tc, &client, &server);

    /* A tampered CLIENT_HELLO is refused and leaves the server untouched. */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_client_hello(&client, hello));
    for (i = 0; i < sizeof(hello); i++) {
        memcpy(bad, hello, sizeof(hello));
        bad[i] ^= 0x01;
        if (naion448_csm_sess_server_handshake(&server, bad, m1, sizeof(m1),
                                               &mlen) != NAION448_CSM_ERR_VERIFY_FAILED) {
            CuFail(tc, "tampered hello accepted");
            break;
        }
    }
    CuAssertTrue(tc, !server.handshake_complete);

    /* Honest handshake, then tampered SERVER_RESPONSE is refused by the
     * client and the client stays un-handshaken. */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_server_handshake(&server, hello, m1,
                                                         sizeof(m1), &mlen));
    for (i = 0; i < mlen; i++) {
        memcpy(bad, m1, mlen);
        bad[i] ^= 0x01;
        if (naion448_csm_sess_client_finish(&client, bad, mlen) !=
            NAION448_CSM_ERR_VERIFY_FAILED) {
            CuFail(tc, "tampered server response accepted");
            break;
        }
    }
    CuAssertTrue(tc, !client.handshake_complete);

    /* Wrong length is refused. */
    CuAssertIntEquals(tc, NAION448_CSM_ERR_INVALID_ARGUMENT,
                      naion448_csm_sess_client_finish(&client, m1, mlen - 1));

    /* A client with a different CA trust anchor rejects the response. */
    {
        naion448_csm_sess_client other;
        naion448_keypair not_ca;
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign_keypair(&not_ca, csm_seed_a));
        CuAssertIntEquals(tc, NAION448_CSM_OK,
                          naion448_csm_sess_client_create(&other, csm_seed_a,
                                                          not_ca.public_key));
        CuAssertIntEquals(tc, NAION448_CSM_ERR_VERIFY_FAILED,
                          naion448_csm_sess_client_finish(&other, m1, mlen));
    }
    (void) ca;
    (void) casig;
}

static void test_naion448_csm_sess_tamper(CuTest *tc) {
    naion448_csm_sess_client client;
    naion448_csm_sess_server server;
    uint8_t pkt[1024], bad[1024], out[1024], msg[8];
    size_t plen = 0, olen = 0, i;

    sess_make_pair(tc, &client, &server);
    sess_handshake(tc, &client, &server);
    memset(msg, 0x22, sizeof(msg));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_client_encrypt(&client, msg, sizeof(msg),
                                                       pkt, sizeof(pkt), &plen));
    for (i = 0; i < plen; i++) {
        memcpy(bad, pkt, plen);
        bad[i] ^= 0x80;
        CuAssertIntEquals(tc, NAION448_CSM_ERR_VERIFY_FAILED,
                          naion448_csm_sess_server_decrypt(&server, bad, plen, out,
                                                           sizeof(out), &olen));
    }
    for (i = 0; i < plen; i++) {
        CuAssertTrue(tc, naion448_csm_sess_server_decrypt(&server, pkt, i, out,
                                                          sizeof(out), &olen) !=
                     NAION448_CSM_OK);
    }
}

/* ----- coexistence and mutual exclusion with naion ----- */

static void test_naion448_csm_coexistence(CuTest *tc) {
    naion448_csm_client c448_client;
    naion448_csm_server c448_server;
    naion_csm_client c_client;
    naion_csm_server c_server;
    uint8_t pkt[1024], out[1024], msg[8];
    size_t plen = 0, olen = 0;

    csm_setup_seeds();
    naion_set_random_provider(test_random_provider);

    /* Both variants run in the same process. */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_server_create(&c448_server, csm_seed_b));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_create(&c448_client, csm_seed_a,
                                                 c448_server.ed_public_key));
    CuAssertIntEquals(tc, NAION_CSM_OK,
                      naion_csm_server_create(&c_server, csm_seed_b));
    CuAssertIntEquals(tc, NAION_CSM_OK,
                      naion_csm_client_create(&c_client, csm_seed_a,
                                             c_server.ed_public_key));

    memset(msg, 0x99, sizeof(msg));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_encrypt(&c448_client, msg, 8, pkt,
                                                  sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_server_decrypt(&c448_server, pkt, plen, out,
                                                  sizeof(out), &olen));
    CuAssertIntEquals(tc, NAION_CSM_OK,
                      naion_csm_client_encrypt(&c_client, msg, 8, pkt,
                                               sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAION_CSM_OK,
                      naion_csm_server_decrypt(&c_server, pkt, plen, out,
                                               sizeof(out), &olen));

    /* Mutual exclusion: naion cannot open naion448 packets and vice versa. */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_encrypt(&c448_client, msg, 8, pkt,
                                                  sizeof(pkt), &plen));
    CuAssertTrue(tc, naion_csm_server_decrypt(&c_server, pkt, plen, out,
                                              sizeof(out), &olen) != NAION_CSM_OK);

    CuAssertIntEquals(tc, NAION_CSM_OK,
                      naion_csm_client_encrypt(&c_client, msg, 8, pkt,
                                               sizeof(pkt), &plen));
    CuAssertTrue(tc, naion448_csm_server_decrypt(&c448_server, pkt, plen, out,
                                                 sizeof(out), &olen) !=
                 NAION448_CSM_OK);
}

/* ------------------------------------------------------------------------- */
/* Deterministic CSM vectors (PROTOCOL.md, curve448 variant section) */
/* ------------------------------------------------------------------------- */

/* The inputs follow the naion vector convention: client seed 0x01*32, server
 * seed 0x02*32, CA seed 0x03*32, the random provider fills 0x5A, the payload
 * is 16 incrementing bytes.  Only the C implementation can reproduce these
 * vectors until the Go and Python ports are synchronized. */
static const char vec_server_ed_pk[] =
    "2eed8972539f15a26cc5c83d342ce1986f82ada1646b1410c03f0cf11a541990c6e68a7f"
    "f8779531931cacde9d6add807ead2d89581f9e2900";
static const char vec_client_ed_pk[] =
    "b95982b46f9bebc5675733aafe2f92f059660869ec93bcd50ec83d3d714c3ca5cc341c9e"
    "0ad4594d281982938cdf2d2b195f4c19698a093500";
static const char vec_ca_ed_pk[] =
    "514c9911da1e082313bccebb9129571ac1cd6e73f4e6543fafb9f40334c9e4396ad00658"
    "9694301e0d715f4f3c841cc0ab558a37fb3e4acc00";
static const char vec_ca_sig[] =
    "b8e71828e173f1d59d03ca110a9427a828949f400680a8ab48ed438ceb357e7336930175"
    "a937b246ad2cea53ac30d3fd1dd8a9a6fc4a4b78005df5ba0dca63e5b7d68c08998edc2c"
    "eb0c6a22c939ff25101a4e0de866297b107df163d0017a50f927f8d428f25b55f7797457"
    "74c6e0c83700";
static const char vec_c2s_derived[] =
    "2d815c896674f0b4b639d651bc13c86d4054e3b537bfeb56c334b34269f34b813c4a2ffb"
    "393ce97cbc96a13a05f28b6f656cfec3efd2fbbb00fb18e6f537d054b52b664dc541f096"
    "077fb92ebb7b901736556f87e79fc686a5e090e1dd4249bda0f6b431b35edae1b2239a22"
    "1a2641bf2e000bfab35f68e504792e6a969971e3400077505542d6b41ee1fc8a76c0a858"
    "621bcfeb46eebdb560879b29db79ab3b80e5e55367b3c114d4f7fe30d562e1a7ea6842c3"
    "659459eb6bce34b486e41527e210a1404764be9071dcb7f99d5a33ddbb53f4a97bc91aff"
    "3c597a6364b0b5f3a755d2b48600591d65c93002069b6f15e9bd7e5f45ae7731682f77ee"
    "e5845a12d3e411";
static const char vec_s2c_derived[] =
    "25f427b1e9cd0bb2ca85afa39fec0bda5b86006277015630a29858eaf61e3686e30b2ef0"
    "db0623baef461b98fb2139a111bfac0480d73c7980c3477af21e1654a35e79e9dbea2a90"
    "100ecdce6f91e66986071e601d6db56548d8b11ee1dd1751e9525bbc4eeff34c5f07234e"
    "e3ef33963f000bfab35f68e504792e6a969971e3400077505542d6b41ee1fc8a76c0a858"
    "621bcfeb46eebdb560879b29db79ab3b80e5e55367b3c114d4f7a2fb63f9453739d838c3"
    "94a881d1e5d3fbde3ececd0c40be7cc6f604097afaf8";
static const char vec_c2s_random[] =
    "b3b2cd94f18770ccccf51e193412b169cdb243349aac8fa5b24c6b7d0d5d8d8df9872c36"
    "9db570a27bfffb500a1e5ec4aa0e3ace9abb57338036e51d56a5516caebdee3368b0ccc8"
    "f7a309b6e3d8dae3e5c517022685e36273f8f2b3ef860fb5bc0ddaad21b29f1f74233ded"
    "5bbcbe3a21000bfab35f68e504792e6a969971e3400077505542d6b41ee1fc8a76c0a858"
    "621bcfeb46eebdb560879b29db79ab3b80e5e55367b3c114d4f75a5a5a5a5a5a5a5a5a5a"
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a988a2a8ad4f33fdef1813a08917b042a31eb4a5010bc"
    "0810b796f341c32cf72a3ed65e74f6cb9dca8f3ff3d90f6c2632f04e5b77f2c0d9ca4e85"
    "800084bce1936a9f9438d1b46236f3a752e32d28b7ca7763c65ea157a65fac";
static const char vec_s2c_random[] =
    "4ae6ecfb7f4f2c8bcbf5cbe0405fd31963c16536f66ce212eb8852e4027a4147020435cf"
    "d982f5d872fdb2037e674dea33ee524f4115ad53003bb96b3e6255297d3991172226a120"
    "d6b2b5011dbbfcc839c5bd122490a1f936b1f274c9d62056eb34f675287a8ecf4ce96a22"
    "f23f11dd26000bfab35f68e504792e6a969971e3400077505542d6b41ee1fc8a76c0a858"
    "621bcfeb46eebdb560879b29db79ab3b80e5e55367b3c114d4f75a5a5a5a5a5a5a5a5a5a"
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a8b2c709d5e932c8db67c4fce1748fc35ab077e5fa413"
    "00a426ae452beb446fb9";
static const char vec_ca_cert[] =
    "2eed8972539f15a26cc5c83d342ce1986f82ada1646b1410c03f0cf11a541990c6e68a7f"
    "f8779531931cacde9d6add807ead2d89581f9e2900b8e71828e173f1d59d03ca110a9427"
    "a828949f400680a8ab48ed438ceb357e7336930175a937b246ad2cea53ac30d3fd1dd8a9"
    "a6fc4a4b78005df5ba0dca63e5b7d68c08998edc2ceb0c6a22c939ff25101a4e0de86629"
    "7b107df163d0017a50f927f8d428f25b55f779745774c6e0c83700";
static const char vec_sess_hello[] =
    "0bfab35f68e504792e6a969971e3400077505542d6b41ee1fc8a76c0a858621bcfeb46ee"
    "bdb560879b29db79ab3b80e5e55367b3c114d4f7b95982b46f9bebc5675733aafe2f92f0"
    "59660869ec93bcd50ec83d3d714c3ca5cc341c9e0ad4594d281982938cdf2d2b195f4c19"
    "698a0935002d0b4c5c45983f759d567adc689ddfd531e16e29ef0d3ac941adf2a62965e5"
    "11f94bd81921415efdfbeb6aedee8029d21704be7d4e7d6a4c004b520196cbaeb39777e1"
    "6ba5552eb132ed99be7927e9d67b5a3d65e4a0a11abc1b37cbc006b651b83adb0b9ec7fa"
    "3553e76fd710a457282d00";
static const char vec_sess_response[] =
    "0bfab35f68e504792e6a969971e3400077505542d6b41ee1fc8a76c0a858621bcfeb46ee"
    "bdb560879b29db79ab3b80e5e55367b3c114d4f7a086de619b7ea1563813be8eb8e49880"
    "a86ad7f7e2a73fadb05072730aeded320dde0bb598d641bd44126bf854e4d4a7dc59cfea"
    "e20d490000b5bc28f050cd55303fa2713ac97e33494be5c1495dbb216142287bd4bdc0a7"
    "2c8d8d18c05546cc0156a9f0816c82d49737540929e9abd030002eed8972539f15a26cc5"
    "c83d342ce1986f82ada1646b1410c03f0cf11a541990c6e68a7ff8779531931cacde9d6a"
    "dd807ead2d89581f9e2900b8e71828e173f1d59d03ca110a9427a828949f400680a8ab48"
    "ed438ceb357e7336930175a937b246ad2cea53ac30d3fd1dd8a9a6fc4a4b78005df5ba0d"
    "ca63e5b7d68c08998edc2ceb0c6a22c939ff25101a4e0de866297b107df163d0017a50f9"
    "27f8d428f25b55f779745774c6e0c83700";
static const char vec_sess_key[] =
    "42c5a478e4b23f83147f5f0f1b30ea5cb6448936d17ce73a8c4a02160e90df94";
static const char vec_sess_c2s[] =
    "4978c7560b73f31791da7b3d8efc4f836f96428b02ec5077b228d6dda926f3b8e9675d41"
    "9c2530e4b33b96deb12b0a26be9963755aa9af3d80b84498a80c8762cae150f2d6d0bd0c"
    "68854a93a80eab4bc289637373f60dba564b1be65d6df5842618e41a5c983b7fb4828a61"
    "7c0e01c11c005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a2b058073dd62"
    "38fcfea2429d88cdef85d7a6fab9e90e6b6b432f3b9cd1ac3e8a";
static const char vec_sess_s2c[] =
    "81afe1309263696339a58c28c83217276a94070b0b1c28e798004d1f04a5811cb633dd62"
    "e9c2ad35a5769719e0ff23f73b89be6ddd19ac60804599500d9e6f680670e7894a465ecd"
    "54945935a7b7148cd13be58d84a8bcf5c6d1f68c90cd66c4aaa6985330c5b9eb967ab356"
    "511184ab30005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a2b058073dd62"
    "38fcfea2429d88cdef85d7a6fab9e90e6b6b432f3b9cd1ac3e8a";

static void test_naion448_csm_vectors(CuTest *tc) {
    static char hex[1025];
    naion448_csm_client client;
    naion448_csm_server server;
    naion448_csm_ca_server ca_server;
    naion448_csm_ca_client ca_client;
    naion448_csm_sess_client sess_client;
    naion448_csm_sess_server sess_server;
    naion448_keypair ca;
    uint8_t casig[114];
    uint8_t pkt[1024], out[1024], msg[16];
    uint8_t hello[227], m1[341];
    size_t plen = 0, olen = 0, mlen = 0;
    int i;

    csm_setup_seeds();
    naion_set_random_provider(test_random_provider);
    for (i = 0; i < 16; i++) {
        msg[i] = (uint8_t) i;
    }

    /* Layer 3 identities. */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_server_create(&server, csm_seed_b));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_create(&client, csm_seed_a,
                                                 server.ed_public_key));
    tohex(hex, server.ed_public_key, 57);
    CuAssertStrEquals(tc, vec_server_ed_pk, hex);
    tohex(hex, client.ed_public_key, 57);
    CuAssertStrEquals(tc, vec_client_ed_pk, hex);

    /* Derived mode (the default): no nonce field. */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_encrypt(&client, msg, sizeof(msg),
                                                  pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, 259, (int) plen);
    tohex(hex, pkt, plen);
    CuAssertStrEquals(tc, vec_c2s_derived, hex);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_server_decrypt(&server, pkt, plen, out,
                                                  sizeof(out), &olen));
    CuAssertIntEquals(tc, 16, (int) olen);
    CuAssertTrue(tc, memcmp(msg, out, 16) == 0);

    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_server_encrypt(&server, msg, sizeof(msg),
                                                  pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, 202, (int) plen);
    tohex(hex, pkt, plen);
    CuAssertStrEquals(tc, vec_s2c_derived, hex);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_decrypt(&client, pkt, plen, out,
                                                  sizeof(out), &olen));
    CuAssertIntEquals(tc, 16, (int) olen);

    /* Random mode: nonce = 24 x 0x5A. */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_encrypt_ex(&client, msg, sizeof(msg),
                                                     pkt, sizeof(pkt), &plen,
                                                     NAION448_CSM_NONCE_RANDOM));
    CuAssertIntEquals(tc, 283, (int) plen);
    tohex(hex, pkt, plen);
    CuAssertStrEquals(tc, vec_c2s_random, hex);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_server_decrypt_ex(&server, pkt, plen, out,
                                                     sizeof(out), &olen,
                                                     NAION448_CSM_NONCE_RANDOM));
    CuAssertIntEquals(tc, 16, (int) olen);

    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_server_encrypt_ex(&server, msg, sizeof(msg),
                                                     pkt, sizeof(pkt), &plen,
                                                     NAION448_CSM_NONCE_RANDOM));
    CuAssertIntEquals(tc, 226, (int) plen);
    tohex(hex, pkt, plen);
    CuAssertStrEquals(tc, vec_s2c_random, hex);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_decrypt_ex(&client, pkt, plen, out,
                                                     sizeof(out), &olen,
                                                     NAION448_CSM_NONCE_RANDOM));
    CuAssertIntEquals(tc, 16, (int) olen);

    /* Layer 4 CA: certificate and the identical derived packet. */
    csm_make_ca(tc, &ca, casig);
    tohex(hex, ca.public_key, 57);
    CuAssertStrEquals(tc, vec_ca_ed_pk, hex);
    tohex(hex, casig, 114);
    CuAssertStrEquals(tc, vec_ca_sig, hex);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_server_create(&ca_server, csm_seed_b,
                                                    casig));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_client_create(&ca_client, csm_seed_a,
                                                    ca.public_key));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_handshake_response(&ca_server, m1,
                                                         sizeof(m1), &mlen));
    CuAssertIntEquals(tc, 171, (int) mlen);
    tohex(hex, m1, mlen);
    CuAssertStrEquals(tc, vec_ca_cert, hex);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_handshake_verify(&ca_client, m1, mlen));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_client_encrypt(&ca_client, msg,
                                                     sizeof(msg), pkt,
                                                     sizeof(pkt), &plen));
    CuAssertIntEquals(tc, 259, (int) plen);
    tohex(hex, pkt, plen);
    CuAssertStrEquals(tc, vec_c2s_derived, hex);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_ca_server_decrypt(&ca_server, pkt, plen,
                                                     out, sizeof(out), &olen));
    CuAssertIntEquals(tc, 16, (int) olen);

    /* Layer 5 SESSION: hello, response, session key and packets. */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_server_create(&sess_server, csm_seed_b,
                                                      casig));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_client_create(&sess_client, csm_seed_a,
                                                      ca.public_key));
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_client_hello(&sess_client, hello));
    tohex(hex, hello, 227);
    CuAssertStrEquals(tc, vec_sess_hello, hex);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_server_handshake(&sess_server, hello,
                                                         m1, sizeof(m1),
                                                         &mlen));
    CuAssertIntEquals(tc, 341, (int) mlen);
    tohex(hex, m1, mlen);
    CuAssertStrEquals(tc, vec_sess_response, hex);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_client_finish(&sess_client, m1, mlen));
    tohex(hex, sess_client.session_aead_key, 32);
    CuAssertStrEquals(tc, vec_sess_key, hex);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_client_encrypt(&sess_client, msg,
                                                       sizeof(msg), pkt,
                                                       sizeof(pkt), &plen));
    CuAssertIntEquals(tc, 170, (int) plen);
    tohex(hex, pkt, plen);
    CuAssertStrEquals(tc, vec_sess_c2s, hex);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_server_decrypt(&sess_server, pkt, plen,
                                                       out, sizeof(out),
                                                       &olen));
    CuAssertIntEquals(tc, 16, (int) olen);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_server_encrypt(&sess_server, msg,
                                                       sizeof(msg), pkt,
                                                       sizeof(pkt), &plen));
    CuAssertIntEquals(tc, 170, (int) plen);
    tohex(hex, pkt, plen);
    CuAssertStrEquals(tc, vec_sess_s2c, hex);
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_sess_client_decrypt(&sess_client, pkt, plen,
                                                       out, sizeof(out),
                                                       &olen));
    CuAssertIntEquals(tc, 16, (int) olen);

    naion_set_random_provider(NULL);
}

/* Vectors from the plan06 strictness experiment. */
static const char vec_so_honest_pk[] =
    "90b9eb6578fbe2632f7f03e238244d06359a69142ed81077430cc0bf41dd95e52b33eedb"
    "6945779053111cb04eb7613d6ae5b10c0d81a2d880";
static const char vec_so_honest_sig[] =
    "da92d6a40fa08567390a5fc21b8e6429b11233f39ccc96e12b03806598fe13ba008576cd"
    "3c5ba3a0a4541f04f6055cbd299c71e2334025dd80633ca65c975a6234b4c196c80326c8"
    "623734d1ac3e82a9bde383244829b8e58ffa1c2a80621378f91f0a817678246210c271cd"
    "fead8e822300";
static const char vec_so_mixed_pk[] =
    "6f46149a87041d9cd080fc1dc7dbb2f9ca6596ebd127ef88bcf33f40bd226a1ad4cc1124"
    "96ba886faceee34fb1489ec2951a4ef3f27e5d2700";
static const char vec_so_mixed_sig_even[] =
    "da92d6a40fa08567390a5fc21b8e6429b11233f39ccc96e12b03806598fe13ba008576cd"
    "3c5ba3a0a4541f04f6055cbd299c71e2334025dd805591389a159bf194ac40eea654cbc7"
    "65a486f76673276dba43e621198b9778ab810f7792c55ecbd55932a6b0a4c5c453949478"
    "f4ff22f43c00";
static const char vec_so_mixed_sig_odd[] =
    "00dc4424e6f714decb2cd28f2bfe996ea3fa832ce989b1c9dbc73b1ecd75809ef1074e61"
    "c9d37931c4b5ecfdbe29c5cc73e1117514c752b2000db09b00bd0ad1953705936d8b85ce"
    "76ef48b032b8ed5169defed06f7d02eb27535ad80fe7ca52a61d4b08031c0ad249708091"
    "b9c80b0f0700";
static const char vec_so_msg0[] =
    "0000000000000000000000000000000000000000000000000000000000000000";
static const char vec_so_msg1[] =
    "0101010101010101010101010101010101010101010101010101010101010101";
static const char vec_so_identity_pk[] =
    "010000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000";
static const char vec_so_identity_sig[] =
    "010000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000";
static const char vec_so_order2_pk[] =
    "fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffff"
    "ffffffffffffffffffffffffffffffffffffffff00";
static const char vec_so_order2_sig[] =
    "fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffff"
    "ffffffffffffffffffffffffffffffffffffffff00000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000";
static const char vec_so_y0s0_pk[] =
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000";
static const char vec_so_y0s0_sig[] =
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000";
static const char vec_so_y0s1_pk[] =
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000080";
static const char vec_so_y0s1_sig[] =
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000080000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000";

/* Fixed regression vectors for the verifier's strictness (plan06 4.3).
 * A mixed-order key A' = A + T still verifies: the equation is cofactored
 * and the key holder made the signature.  The small-order keys must be
 * rejected; before the fix the two y = 0 keys accepted signatures that
 * need no private key at all. */
static void test_naion448_ed448_small_order(CuTest *tc) {
    uint8_t msg[32], pk[57], sig[114], xpk[56];

    CuAssertIntEquals(tc, 0, hex1(vec_so_msg0, msg, 32));
    CuAssertIntEquals(tc, 0, hex1(vec_so_honest_pk, pk, 57));
    CuAssertIntEquals(tc, 0, hex1(vec_so_honest_sig, sig, 114));
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_sign_verify(sig, pk, msg, sizeof(msg)));

    /* Mixed-order public key: both challenge parities verify.  The even
     * case carries the 0x00 message, the odd case the 0x01 message. */
    CuAssertIntEquals(tc, 0, hex1(vec_so_mixed_pk, pk, 57));
    CuAssertIntEquals(tc, 0, hex1(vec_so_mixed_sig_even, sig, 114));
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_sign_verify(sig, pk, msg, sizeof(msg)));
    CuAssertIntEquals(tc, 0, hex1(vec_so_msg1, msg, 32));
    CuAssertIntEquals(tc, 0, hex1(vec_so_mixed_sig_odd, sig, 114));
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_sign_verify(sig, pk, msg, sizeof(msg)));

    /* Small-order public keys with R the same point and S = 0: these
     * signatures are forged without any private key and must fail. */
    CuAssertIntEquals(tc, 0, hex1(vec_so_y0s0_pk, pk, 57));
    CuAssertIntEquals(tc, 0, hex1(vec_so_y0s0_sig, sig, 114));
    CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                      naion448_sign_verify(sig, pk, msg, sizeof(msg)));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_KEY,
                      naion448_sign_pk_to_x448(xpk, pk));

    CuAssertIntEquals(tc, 0, hex1(vec_so_y0s1_pk, pk, 57));
    CuAssertIntEquals(tc, 0, hex1(vec_so_y0s1_sig, sig, 114));
    CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                      naion448_sign_verify(sig, pk, msg, sizeof(msg)));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_KEY,
                      naion448_sign_pk_to_x448(xpk, pk));

    CuAssertIntEquals(tc, 0, hex1(vec_so_identity_pk, pk, 57));
    CuAssertIntEquals(tc, 0, hex1(vec_so_identity_sig, sig, 114));
    CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                      naion448_sign_verify(sig, pk, msg, sizeof(msg)));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_KEY,
                      naion448_sign_pk_to_x448(xpk, pk));

    CuAssertIntEquals(tc, 0, hex1(vec_so_order2_pk, pk, 57));
    CuAssertIntEquals(tc, 0, hex1(vec_so_order2_sig, sig, 114));
    CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                      naion448_sign_verify(sig, pk, msg, sizeof(msg)));
    CuAssertIntEquals(tc, NAION448_ERR_INVALID_KEY,
                      naion448_sign_pk_to_x448(xpk, pk));
}

/* ------------------------------------------------------------------------- */
/* Suite                                                                     */
/* ------------------------------------------------------------------------- */

CuSuite *TestNaion448Suite(void) {
    CuSuite *suite = CuSuiteNew();

    SUITE_ADD_TEST(suite, test_naion448_shake256);
    SUITE_ADD_TEST(suite, test_naion448_ed448_vectors);
    SUITE_ADD_TEST(suite, test_naion448_ed448_deterministic);
    SUITE_ADD_TEST(suite, test_naion448_ed448_sk_to_keypair);
    SUITE_ADD_TEST(suite, test_naion448_ed448_negative);
    SUITE_ADD_TEST(suite, test_naion448_ed448_s_bound);
    SUITE_ADD_TEST(suite, test_naion448_ed448_bad_points);
    SUITE_ADD_TEST(suite, test_naion448_ed448_small_order);
    SUITE_ADD_TEST(suite, test_naion448_x448_vectors);
    SUITE_ADD_TEST(suite, test_naion448_x448_iteration);
    SUITE_ADD_TEST(suite, test_naion448_x448_negative);
    SUITE_ADD_TEST(suite, test_naion448_key_conversion);
    SUITE_ADD_TEST(suite, test_naion448_key_conversion_negative);
    SUITE_ADD_TEST(suite, test_naion448_arguments);
    SUITE_ADD_TEST(suite, test_naion448_csm_create_wipe);
    SUITE_ADD_TEST(suite, test_naion448_csm_roundtrip);
    SUITE_ADD_TEST(suite, test_naion448_csm_nonce_modes);
    SUITE_ADD_TEST(suite, test_naion448_csm_tamper);
    SUITE_ADD_TEST(suite, test_naion448_csm_sizes_and_budget);
    SUITE_ADD_TEST(suite, test_naion448_csm_udp_budget);
    SUITE_ADD_TEST(suite, test_naion448_csm_bad_identity);
    SUITE_ADD_TEST(suite, test_naion448_csm_state_errors);
    SUITE_ADD_TEST(suite, test_naion448_csm_ca_flow);
    SUITE_ADD_TEST(suite, test_naion448_csm_sess_flow);
    SUITE_ADD_TEST(suite, test_naion448_csm_sess_rejects);
    SUITE_ADD_TEST(suite, test_naion448_csm_sess_tamper);
    SUITE_ADD_TEST(suite, test_naion448_csm_coexistence);
    SUITE_ADD_TEST(suite, test_naion448_csm_vectors);

    return suite;
}
