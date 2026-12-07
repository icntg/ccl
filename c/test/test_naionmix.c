/*
 * test_naionmix.c - unit tests for the naionmix hybrid variant (Ed448
 * identity signatures + X25519 key exchange, plan08): the static key
 * derivation, the two helpers, and the CSM engines instantiated from
 * csm_core.h with NAION_CSM_PROV_STATIC_X_SEPARATE = 1.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cutest/cutest.h"
#include "../ccl.h"

/* The fixed inputs of the PROTOCOL.md vectors: client seed 0x01*32,
 * server seed 0x02*32, CA seed 0x03*32. */
static uint8_t csm_seed_a[32], csm_seed_b[32], csm_seed_ca[32];

static void mix_seeds_init(void) {
    size_t i;
    for (i = 0; i < 32; i++) {
        csm_seed_a[i] = 0x01U;
        csm_seed_b[i] = 0x02U;
        csm_seed_ca[i] = 0x03U;
    }
}

/* A matched client/server pair from the fixed seeds. */
static void mix_make_pair(CuTest *tc, naionmix_csm_client *client,
                          naionmix_csm_server *server) {
    mix_seeds_init();
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_create(server, csm_seed_b));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_create(client, csm_seed_a,
                                                 server->ed_public_key,
                                                 server->static_xpk));
    (void) tc;
}

/* ------------------------------------------------------------------------- */
/* key derivation and helpers (plan08 10.2 item 1)                            */
/* ------------------------------------------------------------------------- */

static void test_naionmix_static_key_derivation(CuTest *tc) {
    uint8_t pk1[32], pk2[32], pk_other[32];
    uint8_t seed_other[32];
    /* independent recomputation of the 6.1 formula */
    static const uint8_t label[16] = { 'n', 'a', 'i', 'o', 'n', 'm', 'i', 'x',
                                       '.', 'c', 's', 'm', '.', 'k', 'e', 'y' };
    uint8_t block[16U + 32U], xsk[32], expect[32];
    size_t i;

    mix_seeds_init();
    memset(seed_other, 0x77, sizeof(seed_other));

    /* deterministic */
    CuAssertIntEquals(tc, NAIONMIX_OK,
                      naionmix_static_x_public_key(pk1, csm_seed_a));
    CuAssertIntEquals(tc, NAIONMIX_OK,
                      naionmix_static_x_public_key(pk2, csm_seed_a));
    CuAssertTrue(tc, memcmp(pk1, pk2, 32) == 0);
    /* different seed -> different key */
    CuAssertIntEquals(tc, NAIONMIX_OK,
                      naionmix_static_x_public_key(pk_other, seed_other));
    CuAssertTrue(tc, memcmp(pk1, pk_other, 32) != 0);
    /* matches SHAKE256("naionmix.csm.key" || seed) -> X25519 base */
    for (i = 0; i < 16; i++) {
        block[i] = label[i];
    }
    memcpy(block + 16U, csm_seed_a, 32);
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_shake256(xsk, 32, block, sizeof(block)));
    CuAssertIntEquals(tc, 0, naion_scalarmult_curve25519_base(expect, xsk));
    CuAssertTrue(tc, memcmp(pk1, expect, 32) == 0);

    /* argument checks */
    CuAssertIntEquals(tc, NAIONMIX_ERR_INVALID_ARGUMENT,
                      naionmix_static_x_public_key(NULL, csm_seed_a));
    CuAssertIntEquals(tc, NAIONMIX_ERR_INVALID_ARGUMENT,
                      naionmix_static_x_public_key(pk1, NULL));
}

static void test_naionmix_ca_sign_helper(CuTest *tc) {
    uint8_t ed_pk[57], xpk[32], sig[114], msg[89];
    naion448_keypair ca_kp;

    mix_seeds_init();
    CuAssertIntEquals(tc, NAIONMIX_OK,
                      naionmix_static_x_public_key(xpk, csm_seed_b));
    /* any bytes work as the identity public key for this helper check */
    memset(ed_pk, 0x11, sizeof(ed_pk));

    CuAssertIntEquals(tc, NAIONMIX_OK,
                      naionmix_ca_sign(sig, ed_pk, xpk, csm_seed_ca));
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_sign_keypair(&ca_kp, csm_seed_ca));
    memcpy(msg, ed_pk, 57);
    memcpy(msg + 57, xpk, 32);
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_sign_verify(sig, ca_kp.public_key, msg, 89));
    /* a different static key must not verify */
    msg[57] ^= 0xFFU;
    CuAssertIntEquals(tc, NAION448_ERR_VERIFY,
                      naion448_sign_verify(sig, ca_kp.public_key, msg, 89));

    CuAssertIntEquals(tc, NAIONMIX_ERR_INVALID_ARGUMENT,
                      naionmix_ca_sign(NULL, ed_pk, xpk, csm_seed_ca));
    CuAssertIntEquals(tc, NAIONMIX_ERR_INVALID_ARGUMENT,
                      naionmix_ca_sign(sig, NULL, xpk, csm_seed_ca));
    CuAssertIntEquals(tc, NAIONMIX_ERR_INVALID_ARGUMENT,
                      naionmix_ca_sign(sig, ed_pk, NULL, csm_seed_ca));
    CuAssertIntEquals(tc, NAIONMIX_ERR_INVALID_ARGUMENT,
                      naionmix_ca_sign(sig, ed_pk, xpk, NULL));
}

/* ------------------------------------------------------------------------- */
/* Layer 3 (plan08 10.2 item 2)                                               */
/* ------------------------------------------------------------------------- */

static void test_naionmix_csm_create_wipe(CuTest *tc) {
    naionmix_csm_client client;
    naionmix_csm_server server;
    int i;

    mix_make_pair(tc, &client, &server);
    for (i = 0; i < 32; i++) {
        CuAssertIntEquals(tc, 0x01, client.ed_seed[i]);
        CuAssertIntEquals(tc, 0x02, server.ed_seed[i]);
    }
    /* both halves of the identity key pair are stored (D5) */
    CuAssertTrue(tc, memcmp(client.ed_secret_key, client.ed_public_key, 57) == 0);
    CuAssertTrue(tc, !server.client_public_key_initialized);
    /* the static key pair matches the public derivation of the seed */
    {
        uint8_t expect[32];
        CuAssertIntEquals(tc, NAIONMIX_OK,
                          naionmix_static_x_public_key(expect, csm_seed_b));
        CuAssertTrue(tc, memcmp(server.static_xpk, expect, 32) == 0);
    }

    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_create(NULL, csm_seed_a,
                                                 server.ed_public_key,
                                                 server.static_xpk));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_create(&client, NULL,
                                                 server.ed_public_key,
                                                 server.static_xpk));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_create(&client, csm_seed_a, NULL,
                                                 server.static_xpk));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_create(&client, csm_seed_a,
                                                 server.ed_public_key, NULL));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_server_create(NULL, csm_seed_b));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_server_create(&server, NULL));

    naionmix_csm_client_wipe(&client);
    naionmix_csm_server_wipe(&server);
    for (i = 0; i < 32; i++) {
        CuAssertIntEquals(tc, 0, client.ed_seed[i]);
        CuAssertIntEquals(tc, 0, server.ed_seed[i]);
    }
    naionmix_csm_client_wipe(NULL);
    naionmix_csm_server_wipe(NULL);
    (void) i;
}

static void test_naionmix_csm_roundtrip(CuTest *tc) {
    naionmix_csm_client client;
    naionmix_csm_server server;
    uint8_t pkt[1024], out[1024], msg[16];
    size_t plen = 0, olen = 0;
    int i;

    mix_make_pair(tc, &client, &server);
    for (i = 0; i < 16; i++) {
        msg[i] = (uint8_t) i;
    }
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_encrypt(&client, msg, sizeof(msg), pkt,
                                                  sizeof(pkt), &plen));
    CuAssertIntEquals(tc, (int) naionmix_csm_client_encrypt_size(16), (int) plen);
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_decrypt(&server, pkt, plen, out,
                                                  sizeof(out), &olen));
    CuAssertIntEquals(tc, 16, (int) olen);
    CuAssertTrue(tc, memcmp(msg, out, 16) == 0);
    CuAssertTrue(tc, server.client_public_key_initialized);

    /* server -> client */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_encrypt(&server, msg, sizeof(msg), pkt,
                                                  sizeof(pkt), &plen));
    CuAssertIntEquals(tc, (int) naionmix_csm_server_encrypt_size(16), (int) plen);
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_decrypt(&client, pkt, plen, out,
                                                  sizeof(out), &olen));
    CuAssertIntEquals(tc, 16, (int) olen);
    CuAssertTrue(tc, memcmp(msg, out, 16) == 0);

    /* Empty payload is refused. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_NO_DATA,
                      naionmix_csm_client_encrypt(&client, msg, 0, pkt,
                                                  sizeof(pkt), &plen));
    CuAssertIntEquals(tc, 0, (int) plen);
}

static void test_naionmix_csm_nonce_modes(CuTest *tc) {
    naionmix_csm_client client;
    naionmix_csm_server server;
    uint8_t pkt[1024], out[1024], msg[8];
    size_t plen = 0, olen = 0;
    int mode;

    mix_make_pair(tc, &client, &server);
    memset(msg, 0xAB, sizeof(msg));
    for (mode = 0; mode <= 1; mode++) {
        CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                          naionmix_csm_client_encrypt_ex(&client, msg, sizeof(msg),
                                                         pkt, sizeof(pkt), &plen, mode));
        CuAssertIntEquals(tc, (int) naionmix_csm_client_encrypt_size_ex(8, mode),
                          (int) plen);
        CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                          naionmix_csm_server_decrypt_ex(&server, pkt, plen, out,
                                                         sizeof(out), &olen, mode));
        CuAssertTrue(tc, olen == 8 && memcmp(msg, out, 8) == 0);

        CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                          naionmix_csm_server_encrypt_ex(&server, msg, sizeof(msg),
                                                         pkt, sizeof(pkt), &plen, mode));
        CuAssertIntEquals(tc, (int) naionmix_csm_server_encrypt_size_ex(8, mode),
                          (int) plen);
        CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                          naionmix_csm_client_decrypt_ex(&client, pkt, plen, out,
                                                         sizeof(out), &olen, mode));
        CuAssertTrue(tc, olen == 8 && memcmp(msg, out, 8) == 0);
    }

    /* Mode mismatch must fail in both directions. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_encrypt_ex(&client, msg, 8, pkt,
                                                     sizeof(pkt), &plen,
                                                     NAIONMIX_CSM_NONCE_DERIVED));
    CuAssertTrue(tc, naionmix_csm_server_decrypt_ex(&server, pkt, plen, out,
                                                    sizeof(out), &olen,
                                                    NAIONMIX_CSM_NONCE_RANDOM) !=
                 NAIONMIX_CSM_OK);
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_encrypt_ex(&client, msg, 8, pkt,
                                                     sizeof(pkt), &plen,
                                                     NAIONMIX_CSM_NONCE_RANDOM));
    CuAssertTrue(tc, naionmix_csm_server_decrypt_ex(&server, pkt, plen, out,
                                                    sizeof(out), &olen,
                                                    NAIONMIX_CSM_NONCE_DERIVED) !=
                 NAIONMIX_CSM_OK);
}

static void test_naionmix_csm_sizes_and_budget(CuTest *tc) {
    /* The wire-format numbers of plan08 section 6.5. */
    CuAssertIntEquals(tc, 89, (int) NAIONMIX_CSM_CLIENT_PK_BYTES);
    CuAssertIntEquals(tc, 114 + 32 + 16, (int) NAIONMIX_CSM_PACKET_OVERHEAD_EX(0));
    CuAssertIntEquals(tc, 114 + 32 + 24 + 16, (int) NAIONMIX_CSM_PACKET_OVERHEAD_EX(1));
    /* min packet length c2s (zero-length payload): derived 251, random 275 */
    CuAssertIntEquals(tc, 251, (int) naionmix_csm_client_encrypt_size_ex(0, 0));
    CuAssertIntEquals(tc, 275, (int) naionmix_csm_client_encrypt_size_ex(0, 1));
    /* max payloads: c2s 773/749, s2c 862/838 (derived/random) */
    CuAssertIntEquals(tc, 773, (int) NAIONMIX_CSM_COMPACT_MAX_CLIENT_PAYLOAD_BYTES);
    CuAssertIntEquals(tc, 749, (int) NAIONMIX_CSM_MAX_CLIENT_PAYLOAD_BYTES);
    CuAssertIntEquals(tc, 862, (int) NAIONMIX_CSM_COMPACT_MAX_SERVER_PAYLOAD_BYTES);
    CuAssertIntEquals(tc, 838, (int) NAIONMIX_CSM_MAX_SERVER_PAYLOAD_BYTES);

    /* size functions agree across the layers */
    CuAssertIntEquals(tc, (int) naionmix_csm_client_encrypt_size_ex(10, 1),
                      (int) naionmix_csm_ca_client_encrypt_size_ex(10, 1));
    CuAssertIntEquals(tc, (int) naionmix_csm_server_decrypt_max_plaintext_size_ex(400, 0),
                      (int) naionmix_csm_ca_server_decrypt_max_plaintext_size_ex(400, 0));

    /* decrypt_max_plaintext_size clamps at the fixed overhead */
    CuAssertIntEquals(tc, 0, (int) naionmix_csm_client_decrypt_max_plaintext_size(0));
    CuAssertIntEquals(tc, 0, (int) naionmix_csm_server_decrypt_max_plaintext_size(100));
}

static void test_naionmix_csm_tamper(CuTest *tc) {
    naionmix_csm_client client;
    naionmix_csm_server server;
    uint8_t pkt[1024], out[1024], msg[16];
    size_t plen = 0, olen = 0, i;

    mix_make_pair(tc, &client, &server);
    memset(msg, 0x42, sizeof(msg));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_encrypt(&client, msg, sizeof(msg), pkt,
                                                  sizeof(pkt), &plen));
    /* sanity */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_decrypt(&server, pkt, plen, out,
                                                  sizeof(out), &olen));
    server.client_public_key_initialized = 0;
    for (i = 0; i < plen; i++) {
        pkt[i] ^= 0x80U;
        CuAssertTrue(tc, naionmix_csm_server_decrypt(&server, pkt, plen, out,
                                                     sizeof(out), &olen) !=
                     NAIONMIX_CSM_OK);
        pkt[i] ^= 0x80U;
    }
    /* and the untampered packet still works after the server re-learns */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_decrypt(&server, pkt, plen, out,
                                                  sizeof(out), &olen));
}

static void test_naionmix_csm_wrong_static_key(CuTest *tc) {
    naionmix_csm_client client;
    naionmix_csm_server server, decoy;
    uint8_t pkt[1024], out[1024], msg[8];
    size_t plen = 0, olen = 0;

    mix_make_pair(tc, &client, &server);
    /* a second server's static public key is a valid key - but wrong */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_create(&decoy, csm_seed_ca));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_create(&client, csm_seed_a,
                                                 server.ed_public_key,
                                                 decoy.static_xpk));
    memset(msg, 0x33, sizeof(msg));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_encrypt(&client, msg, sizeof(msg), pkt,
                                                  sizeof(pkt), &plen));
    /* the signature is fine (the identity key is right), the DH is not */
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_CRYPTO,
                      naionmix_csm_server_decrypt(&server, pkt, plen, out,
                                                  sizeof(out), &olen));
}

static void test_naionmix_csm_state_errors(CuTest *tc) {
    naionmix_csm_client client;
    naionmix_csm_server server;
    uint8_t pkt[1024], out[1024], msg[4];
    size_t plen = 0, olen = 0;

    mix_seeds_init();
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_create(&server, csm_seed_b));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_create(&client, csm_seed_a,
                                                 server.ed_public_key,
                                                 server.static_xpk));
    memset(msg, 0x44, sizeof(msg));
    /* the server has not learnt the client yet */
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_STATE,
                      naionmix_csm_server_encrypt(&server, msg, sizeof(msg), pkt,
                                                  sizeof(pkt), &plen));

    /* a client that declares an all-zero static public key: c2s works (it
     * only needs the server's static key), but the server's reply fails at
     * the key exchange with the zero peer key */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_encrypt(&client, msg, sizeof(msg), pkt,
                                                  sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_decrypt(&server, pkt, plen, out,
                                                  sizeof(out), &olen));
    {
        naionmix_csm_client zero;
        CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                          naionmix_csm_client_create(&zero, csm_seed_a,
                                                     server.ed_public_key,
                                                     server.static_xpk));
        memset(zero.static_xpk, 0, sizeof(zero.static_xpk));
        CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                          naionmix_csm_client_encrypt(&zero, msg, sizeof(msg), pkt,
                                                      sizeof(pkt), &plen));
        CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                          naionmix_csm_server_decrypt(&server, pkt, plen, out,
                                                      sizeof(out), &olen));
        CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_CRYPTO,
                          naionmix_csm_server_encrypt(&server, msg, sizeof(msg), pkt,
                                                      sizeof(pkt), &plen));
        naionmix_csm_client_wipe(&zero);
    }
}

/* ------------------------------------------------------------------------- */
/* argument checks (plan08 10.2 item 5)                                       */
/* ------------------------------------------------------------------------- */

static void test_naionmix_csm_arguments(CuTest *tc) {
    naionmix_csm_client client;
    naionmix_csm_server server;
    uint8_t pkt[512], out[512], msg[4];
    size_t plen = 0, olen = 0;

    mix_make_pair(tc, &client, &server);
    memset(msg, 0x55, sizeof(msg));

    /* encrypt: NULLs */
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_encrypt(NULL, msg, 4, pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_encrypt(&client, NULL, 4, pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_encrypt(&client, msg, 4, NULL, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_encrypt(&client, msg, 4, pkt, sizeof(pkt), NULL));
    /* NULL msg with len 0 is the NO_DATA path, not an argument error */
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_NO_DATA,
                      naionmix_csm_client_encrypt(&client, NULL, 0, pkt, sizeof(pkt), &plen));
    /* too small buffer */
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_BUFFER_TOO_SMALL,
                      naionmix_csm_client_encrypt(&client, msg, 4, pkt, 16, &plen));

    /* decrypt: NULLs and short packets */
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_decrypt(NULL, pkt, 100, out, sizeof(out), &olen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_decrypt(&client, NULL, 100, out, sizeof(out), &olen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_decrypt(&client, pkt, 100, NULL, sizeof(out), &olen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_decrypt(&client, pkt, 100, out, sizeof(out), NULL));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_client_decrypt(&client, pkt, 10, out, sizeof(out), &olen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_BUFFER_TOO_SMALL,
                      naionmix_csm_client_decrypt(&client, pkt, 400, out, 8, &olen));

    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_server_decrypt(NULL, pkt, 100, out, sizeof(out), &olen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_server_decrypt(&server, NULL, 100, out, sizeof(out), &olen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_server_decrypt(&server, pkt, 100, NULL, sizeof(out), &olen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_server_decrypt(&server, pkt, 100, out, sizeof(out), NULL));

    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_server_encrypt(NULL, msg, 4, pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_server_encrypt(&server, NULL, 4, pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_server_encrypt(&server, msg, 4, NULL, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_server_encrypt(&server, msg, 4, pkt, sizeof(pkt), NULL));
}

/* ------------------------------------------------------------------------- */
/* Layer 4: CA handshake (plan08 10.2 item 3)                                 */
/* ------------------------------------------------------------------------- */

/* CA key pair from the fixed CA seed plus the matching CA signature over
 * server_ed_pk(57) || server_xpk(32) of the fixed server seed. */
static void mix_make_ca(CuTest *tc, naion448_keypair *ca, uint8_t casig[114]) {
    uint8_t server_ed_pk[57], server_xpk[32];
    naion448_keypair server_kp;

    mix_seeds_init();
    CuAssertIntEquals(tc, NAION448_OK, naion448_sign_keypair(ca, csm_seed_ca));
    CuAssertIntEquals(tc, NAION448_OK,
                      naion448_sign_keypair(&server_kp, csm_seed_b));
    CuAssertIntEquals(tc, NAIONMIX_OK,
                      naionmix_static_x_public_key(server_xpk, csm_seed_b));
    memcpy(server_ed_pk, server_kp.public_key, 57);
    CuAssertIntEquals(tc, NAIONMIX_OK,
                      naionmix_ca_sign(casig, server_ed_pk, server_xpk,
                                       csm_seed_ca));
}

static void test_naionmix_csm_ca_flow(CuTest *tc) {
    naion448_keypair ca;
    naionmix_csm_ca_client client;
    naionmix_csm_ca_server server;
    uint8_t casig[114], m1[256], pkt[1024], out[1024], msg[12];
    size_t mlen = 0, plen = 0, olen = 0;

    mix_make_ca(tc, &ca, casig);
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_ca_server_create(&server, csm_seed_b, casig));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_ca_client_create(&client, csm_seed_a,
                                                    ca.public_key));
    CuAssertTrue(tc, !client.server_key_verified);

    CuAssertIntEquals(tc, 203,
                      (int) naionmix_csm_ca_handshake_response_size());
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_ca_handshake_response(&server, m1, sizeof(m1),
                                                         &mlen));
    CuAssertIntEquals(tc, 203, (int) mlen);

    /* Wrong certificate length is refused. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_ca_handshake_verify(&client, m1, mlen - 1));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_ca_handshake_verify(&client, m1, mlen + 1));

    /* Swapping the static public key inside the certificate must fail the
     * CA signature (the CA signed both public keys as one message). */
    {
        uint8_t bad[256], other_xpk[32];
        memcpy(bad, m1, mlen);
        CuAssertIntEquals(tc, NAIONMIX_OK,
                          naionmix_static_x_public_key(other_xpk, csm_seed_ca));
        memcpy(bad + 57, other_xpk, 32);
        CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_VERIFY_FAILED,
                          naionmix_csm_ca_handshake_verify(&client, bad, mlen));
    }
    /* Swapping the identity public key must fail as well. */
    {
        uint8_t bad[256];
        naion448_keypair other;
        memcpy(bad, m1, mlen);
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign_keypair(&other, csm_seed_a));
        memcpy(bad, other.public_key, 57);
        CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_VERIFY_FAILED,
                          naionmix_csm_ca_handshake_verify(&client, bad, mlen));
    }
    /* Any single flipped byte fails (covers the signature half too). */
    {
        uint8_t bad[256];
        size_t i;
        for (i = 0; i < mlen; i++) {
            memcpy(bad, m1, mlen);
            bad[i] ^= 0x80U;
            if (naionmix_csm_ca_handshake_verify(&client, bad, mlen) !=
                NAIONMIX_CSM_ERR_VERIFY_FAILED) {
                CuFail(tc, "tampered CA cert accepted");
            }
        }
    }

    /* The wrong CA key rejects the honest certificate. */
    {
        naionmix_csm_ca_client other_client;
        naion448_keypair not_ca;
        CuAssertIntEquals(tc, NAION448_OK,
                          naion448_sign_keypair(&not_ca, csm_seed_a));
        CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                          naionmix_csm_ca_client_create(&other_client, csm_seed_a,
                                                        not_ca.public_key));
        CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_VERIFY_FAILED,
                          naionmix_csm_ca_handshake_verify(&other_client, m1, mlen));
    }

    /* Encrypt before the handshake is refused. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_STATE,
                      naionmix_csm_ca_client_encrypt(&client, (const uint8_t *) "x",
                                                     1, pkt, sizeof(pkt), &plen));

    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_ca_handshake_verify(&client, m1, mlen));
    CuAssertTrue(tc, client.server_key_verified);

    /* Full CA roundtrip. */
    memset(msg, 0x44, sizeof(msg));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_ca_client_encrypt(&client, msg, sizeof(msg),
                                                     pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_ca_server_decrypt(&server, pkt, plen, out,
                                                     sizeof(out), &olen));
    CuAssertTrue(tc, olen == 12 && memcmp(msg, out, 12) == 0);
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_ca_server_encrypt(&server, msg, sizeof(msg),
                                                     pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_ca_client_decrypt(&client, pkt, plen, out,
                                                     sizeof(out), &olen));
    CuAssertTrue(tc, olen == 12 && memcmp(msg, out, 12) == 0);

    /* Argument checks. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_ca_handshake_response(NULL, m1, sizeof(m1), &mlen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_ca_handshake_response(&server, NULL, sizeof(m1), &mlen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_BUFFER_TOO_SMALL,
                      naionmix_csm_ca_handshake_response(&server, m1, 100, &mlen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_ca_handshake_verify(NULL, m1, mlen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_ca_handshake_verify(&client, NULL, mlen));
}

/* ------------------------------------------------------------------------- */
/* Layer 5: SESSION (plan08 10.2 item 4)                                      */
/* ------------------------------------------------------------------------- */

static void mix_sess_make_pair(CuTest *tc, naionmix_csm_sess_client *client,
                               naionmix_csm_sess_server *server) {
    naion448_keypair ca;
    uint8_t casig[114];

    /* mix_make_ca signs exactly the keys that the fixed server seed derives,
     * so the certificate inside SERVER_RESPONSE verifies. */
    mix_make_ca(tc, &ca, casig);
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_server_create(server, csm_seed_b, casig));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_client_create(client, csm_seed_a,
                                                      ca.public_key));
}

static void mix_sess_handshake(CuTest *tc, naionmix_csm_sess_client *client,
                               naionmix_csm_sess_server *server) {
    uint8_t hello[NAIONMIX_CSM_SESS_CLIENT_HELLO_BYTES];
    uint8_t resp[NAIONMIX_CSM_SESS_SERVER_RESPONSE_BYTES];
    size_t rlen = 0;

    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_client_hello(client, hello));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_server_handshake(server, hello, resp,
                                                         sizeof(resp), &rlen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_SESS_SERVER_RESPONSE_BYTES, (int) rlen);
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_client_finish(client, resp, rlen));
}

static void test_naionmix_csm_sess_flow(CuTest *tc) {
    naionmix_csm_sess_client client;
    naionmix_csm_sess_server server;
    uint8_t pkt[1024], out[1024], msg[16];
    size_t plen = 0, olen = 0;
    int i;

    mix_sess_make_pair(tc, &client, &server);
    CuAssertTrue(tc, !client.handshake_complete);
    CuAssertTrue(tc, !server.handshake_complete);

    /* Traffic before the handshake is refused. */
    memset(msg, 0x77, sizeof(msg));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_STATE,
                      naionmix_csm_sess_client_encrypt(&client, msg, sizeof(msg),
                                                       pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_STATE,
                      naionmix_csm_sess_client_decrypt(&client, pkt, 200, out,
                                                       sizeof(out), &olen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_STATE,
                      naionmix_csm_sess_server_encrypt(&server, msg, sizeof(msg),
                                                       pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_STATE,
                      naionmix_csm_sess_server_decrypt(&server, pkt, 200, out,
                                                       sizeof(out), &olen));

    mix_sess_handshake(tc, &client, &server);
    CuAssertTrue(tc, client.handshake_complete);
    CuAssertTrue(tc, server.handshake_complete);

    for (i = 0; i < 16; i++) {
        msg[i] = (uint8_t) (0xF0 ^ i);
    }
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_client_encrypt(&client, msg, sizeof(msg),
                                                       pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, (int) naionmix_csm_sess_client_encrypt_size(16),
                      (int) plen);
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_server_decrypt(&server, pkt, plen, out,
                                                       sizeof(out), &olen));
    CuAssertTrue(tc, olen == 16 && memcmp(msg, out, 16) == 0);

    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_server_encrypt(&server, msg, sizeof(msg),
                                                       pkt, sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_client_decrypt(&client, pkt, plen, out,
                                                       sizeof(out), &olen));
    CuAssertTrue(tc, olen == 16 && memcmp(msg, out, 16) == 0);

    /* Both sides derived the same session key. */
    CuAssertTrue(tc, memcmp(client.session_aead_key, server.session_aead_key,
                            sizeof(client.session_aead_key)) == 0);
}

static void test_naionmix_csm_sess_rejects(CuTest *tc) {
    naionmix_csm_sess_client client;
    naionmix_csm_sess_server server;
    uint8_t hello[NAIONMIX_CSM_SESS_CLIENT_HELLO_BYTES];
    uint8_t resp[NAIONMIX_CSM_SESS_SERVER_RESPONSE_BYTES];
    size_t rlen = 0, i;

    mix_sess_make_pair(tc, &client, &server);

    /* Hello: every flipped byte must be rejected by the server. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_client_hello(&client, hello));
    for (i = 0; i < sizeof(hello); i++) {
        uint8_t bad[NAIONMIX_CSM_SESS_CLIENT_HELLO_BYTES];
        memcpy(bad, hello, sizeof(hello));
        bad[i] ^= 0x80U;
        CuAssertTrue(tc, naionmix_csm_sess_server_handshake(&server, bad, resp,
                                                            sizeof(resp), &rlen) !=
                     NAIONMIX_CSM_OK);
    }

    /* Server response: every flipped byte must be rejected by the client. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_client_hello(&client, hello));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_server_handshake(&server, hello, resp,
                                                         sizeof(resp), &rlen));
    for (i = 0; i < rlen; i++) {
        uint8_t bad[NAIONMIX_CSM_SESS_SERVER_RESPONSE_BYTES];
        memcpy(bad, resp, rlen);
        bad[i] ^= 0x80U;
        CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_VERIFY_FAILED,
                          naionmix_csm_sess_client_finish(&client, bad, rlen));
    }
    /* Wrong lengths are refused. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_sess_client_finish(&client, resp, rlen - 1));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_sess_client_finish(&client, resp, rlen + 1));

    /* NULL checks. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_sess_client_hello(NULL, hello));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_sess_client_hello(&client, NULL));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_sess_client_finish(NULL, resp, rlen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_ERR_INVALID_ARGUMENT,
                      naionmix_csm_sess_client_finish(&client, NULL, rlen));
}

/* ------------------------------------------------------------------------- */
/* coexistence and mutual exclusion (plan08 10.2 item 6)                      */
/* ------------------------------------------------------------------------- */

static void test_naionmix_csm_coexistence(CuTest *tc) {
    naion_csm_client c_client;
    naion_csm_server c_server;
    naion448_csm_client c448_client;
    naion448_csm_server c448_server;
    naionmix_csm_client mix_client;
    naionmix_csm_server mix_server;
    uint8_t pkt[1024], out[1024], msg[8];
    size_t plen = 0, olen = 0;

    mix_seeds_init();
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_create(&mix_server, csm_seed_b));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_create(&mix_client, csm_seed_a,
                                                 mix_server.ed_public_key,
                                                 mix_server.static_xpk));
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

    /* All three variants work in the same process. */
    memset(msg, 0x99, sizeof(msg));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_encrypt(&mix_client, msg, 8, pkt,
                                                  sizeof(pkt), &plen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_decrypt(&mix_server, pkt, plen, out,
                                                  sizeof(out), &olen));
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

    /* Mutual exclusion: a naionmix packet must fail on the other servers. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_encrypt(&mix_client, msg, 8, pkt,
                                                  sizeof(pkt), &plen));
    CuAssertTrue(tc, naion448_csm_server_decrypt(&c448_server, pkt, plen, out,
                                                 sizeof(out), &olen) !=
                 NAION448_CSM_OK);
    CuAssertTrue(tc, naion_csm_server_decrypt(&c_server, pkt, plen, out,
                                              sizeof(out), &olen) != NAION_CSM_OK);

    /* ... and the other variants' packets must fail on the naionmix server. */
    CuAssertIntEquals(tc, NAION448_CSM_OK,
                      naion448_csm_client_encrypt(&c448_client, msg, 8, pkt,
                                                  sizeof(pkt), &plen));
    CuAssertTrue(tc, naionmix_csm_server_decrypt(&mix_server, pkt, plen, out,
                                                 sizeof(out), &olen) !=
                 NAIONMIX_CSM_OK);
    CuAssertIntEquals(tc, NAION_CSM_OK,
                      naion_csm_client_encrypt(&c_client, msg, 8, pkt,
                                               sizeof(pkt), &plen));
    CuAssertTrue(tc, naionmix_csm_server_decrypt(&mix_server, pkt, plen, out,
                                                 sizeof(out), &olen) !=
                 NAIONMIX_CSM_OK);
}

/* ------------------------------------------------------------------------- */
/* Deterministic CSM vectors (PROTOCOL.md, naionmix variant section)         */
/* ------------------------------------------------------------------------- */

/* Deterministic random stream: every call fills 0x5A (PROTOCOL.md). */
static void mix_test_random_provider(void *const buf, const size_t size) {
    memset(buf, 0x5A, size);
}

static const char vec_mix_server_ed_pk[] =
    "2eed8972539f15a26cc5c83d342ce1986f82ada1646b1410c03f0cf11a541990c6e68a7ff8779531931cacde9d6add807ead2d89581f9e2900";
static const char vec_mix_client_ed_pk[] =
    "b95982b46f9bebc5675733aafe2f92f059660869ec93bcd50ec83d3d714c3ca5cc341c9e0ad4594d281982938cdf2d2b195f4c19698a093500";
static const char vec_mix_server_xpk[] =
    "13f466fdd758f12b3ff76077fef68a741d107ffdd620dc51fcda2464afdf066a";
static const char vec_mix_client_xpk[] =
    "26ff916f09678674fbb66c9d67051c522562c0413476114eb9dc3f7e48d83d40";
static const char vec_mix_ca_sig[] =
    "7e3455a8cc23296cf03c76df77e19e74369098de962898e8b53eecd203d8556fb54831856ad4c21773895fab952b99e7eab1f09e849b95c78026f66a832b268d60d78c04c5569453009ef0e510cf50e6ce7f6c0dcb3069afc9a29cc52f18999b4040e3cc0d52947ad4363780a4ccbe6c2e00";
static const char vec_mix_c2s_derived[] =
    "4472993ced15787581f5b3aeaaaa83a9841a3fc4c4492c7e585eae696c2efcb4f172b5e4d47c93da1e4b5e507b54eade8b08e85c8867aea200e4551c2daf3c3c93f37f447fb886bb7dd4fab370949f0b1eca42258ea2bc8d42f967a098edc08087c7590c6c085f600a690f23f63987a61e00b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c0c590c973586a6fb552f5155bcb1c6c71c5923e0f5b21e9f31da19b4a790b248114fecabf3b81179c6dafa87a467e54ab8d7acd16d97a1c82609d48351f4b9ce821ed1f31d82484239e19d2eaf7939418f3c6039f66063e1c35139d57b4334935f23d3c3cc2cdaaa998c800a2670d8311dafac02d28b315784";
static const char vec_mix_s2c_derived[] =
    "b0ab43d0dd3c944fb6b2bed94128344ac7b054738baa9a3caaa17fa76a80c1e4715ea9fc835e7b99f752e91ce5907a40ea99b5ca6996c84080d116d205f954f5a315ea8d316aba4372c9f3699fa84c50085fdbc63e1aad0238f8ac9e73106e3377efc2a6e2793845bfc94988a8cbab400700b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c32dc396efb7d963e46724cb5f0de5b7ece7dfacd785f6e13e5f8d7222a798d7e";
static const char vec_mix_c2s_random[] =
    "4643dbbc0e552e868475a373b67c09692219f854fd9335b478c85307e7fbdc5162e2410284f757317484e1048ccdcba528560f614bed877280299a564d1ae07f5c3f43c344aa9bcffd97220cf1d9a5d29d27e0b58fe05469b597a9247b177136a217d92611f577ee9e3e205958be5eef2d00b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5ac85bcad5fdee00719fe6fc588df14921ed1e2e0da05c8eda9cd34199304fa4245150926a13c2b7a4794796c5544665cdd5bc7ec0b04ce4e25237eb1aa7b20c876ade3c26a19ab1399ca3a185202ce3c5f5634174e85b6605800e2211f8466f074db0741d5ef824b37905d89bd3978d9eb6cc4e0d17f4060cf1";
static const char vec_mix_s2c_random[] =
    "09ee8aa23c45a0b91936dce014a69b6c8afad8039db1df656e9de6427a172cacef2eea621682453097bc8d55137aceb55401ce27d6c49fc280f43ccf1c2ef2ee1ea9fd27977885ee7eac428bfeec1bd2feded5d912005297420675b7775ad864b4f2238c348b2cf863636797d3e21f521500b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a03543fa7b49e2519e7965e0ac2775c7fff5f605cd69f05b4a02d4f0b6f3d1f1b";
static const char vec_mix_ca_cert[] =
    "2eed8972539f15a26cc5c83d342ce1986f82ada1646b1410c03f0cf11a541990c6e68a7ff8779531931cacde9d6add807ead2d89581f9e290013f466fdd758f12b3ff76077fef68a741d107ffdd620dc51fcda2464afdf066a7e3455a8cc23296cf03c76df77e19e74369098de962898e8b53eecd203d8556fb54831856ad4c21773895fab952b99e7eab1f09e849b95c78026f66a832b268d60d78c04c5569453009ef0e510cf50e6ce7f6c0dcb3069afc9a29cc52f18999b4040e3cc0d52947ad4363780a4ccbe6c2e00";
static const char vec_mix_sess_hello[] =
    "b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2cb95982b46f9bebc5675733aafe2f92f059660869ec93bcd50ec83d3d714c3ca5cc341c9e0ad4594d281982938cdf2d2b195f4c19698a0935004c71e184f6c5bb40aa6d011062112c64f2a057e9579fd1433104ea2972d3f2618d873be0f5d8c3e6a1edb41692d519a7e655b3b316530641805915a0ede1f8eaa55491a0b7c4f807772900890dbc81fe538d225360d38012362ac1d5119cc0ed7a251f17bcb3f9ba833a8c0e64e135213400";
static const char vec_mix_sess_resp[] =
    "b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2cfe9e5baf3ee32b5f19a26b11b34c94334ada580d047876cee1d6ca8605f45c1eb444a67b15fad04815b340b895f9e53b9fc928e19bf18670002e8e53df6922982aeee55352f8a6966d60c4fc060428f5c3c0103e6a6dc3a70176e977fcd99817cefadffe32f5733cecdc9c0064d81d1f0b002eed8972539f15a26cc5c83d342ce1986f82ada1646b1410c03f0cf11a541990c6e68a7ff8779531931cacde9d6add807ead2d89581f9e290013f466fdd758f12b3ff76077fef68a741d107ffdd620dc51fcda2464afdf066a7e3455a8cc23296cf03c76df77e19e74369098de962898e8b53eecd203d8556fb54831856ad4c21773895fab952b99e7eab1f09e849b95c78026f66a832b268d60d78c04c5569453009ef0e510cf50e6ce7f6c0dcb3069afc9a29cc52f18999b4040e3cc0d52947ad4363780a4ccbe6c2e00";
static const char vec_mix_sess_key[] =
    "a48fc68529aeca44f7be56bc01ab0ffe6bebe67aa82dec117fb16341bca71c73";
static const char vec_mix_sess_c2s[] =
    "1c2b1995805c4c8a9a58a5c52bd910e749c5cae1316850365936468a82987b94f2a658bcf52c2604d7125dbc410bf894e253ce047991a80000ac158edb52455b60f00fc6ca0d87f8c57557196bfddc230d8c5213432c315d32abe476f83f7d68881aa8cd0995d817c72a1345f23118930d005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a78020ed4cfc49a6319cf980bae893fa162aa7bcb3df196b4f6d49ccee7ef08b9";
static const char vec_mix_sess_s2c[] =
    "b3a840951cc07cd36797fb6164062919e4dc2b928ad4824ae0f4ada7e12a950f26a9da905bfbed8ee84ace190c350c39071b0e05b13af7390051c417af7d355696cb011d60a4a4351124f3a9a76b952d2a84b436dd52f63177fd65fd024624b3768e82e10dd49282961099955c924b9a04005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a78020ed4cfc49a6319cf980bae893fa162aa7bcb3df196b4f6d49ccee7ef08b9";

static void tohex_mix(char *dst, const uint8_t *src, size_t n) {
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        dst[2U * i] = digits[src[i] >> 4];
        dst[2U * i + 1] = digits[src[i] & 15U];
    }
    dst[2U * n] = 0;
}

static void assert_hex_mix(CuTest *tc, const char *expect, const uint8_t *actual,
                           size_t n, const char *what) {
    static char hex[1025];
    (void) what;
    tohex_mix(hex, actual, n);
    CuAssertStrEquals_Msg(tc, what, expect, hex);
}

static void test_naionmix_csm_vectors(CuTest *tc) {
    static char hex[1025];
    naion448_keypair ca;
    naionmix_csm_client client;
    naionmix_csm_server server;
    naionmix_csm_ca_client ca_client;
    naionmix_csm_ca_server ca_server;
    naionmix_csm_sess_client sess_client;
    naionmix_csm_sess_server sess_server;
    uint8_t casig[114], m1[256];
    uint8_t hello[NAIONMIX_CSM_SESS_CLIENT_HELLO_BYTES];
    uint8_t resp[NAIONMIX_CSM_SESS_SERVER_RESPONSE_BYTES];
    uint8_t pkt[1024], out[1024], msg[16];
    size_t plen = 0, olen = 0, mlen = 0, resp_len = 0;
    int i;

    mix_seeds_init();
    naion_set_random_provider(mix_test_random_provider);
    for (i = 0; i < 16; i++) {
        msg[i] = (uint8_t) i;
    }

    /* Identities and static keys. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_create(&server, csm_seed_b));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_create(&client, csm_seed_a,
                                                 server.ed_public_key,
                                                 server.static_xpk));
    assert_hex_mix(tc, vec_mix_server_ed_pk, server.ed_public_key, 57,
                   "server_ed_pk vector mismatch");
    assert_hex_mix(tc, vec_mix_client_ed_pk, client.ed_public_key, 57,
                   "client_ed_pk vector mismatch");
    assert_hex_mix(tc, vec_mix_server_xpk, server.static_xpk, 32,
                   "server_xpk vector mismatch");
    assert_hex_mix(tc, vec_mix_client_xpk, client.static_xpk, 32,
                   "client_xpk vector mismatch");

    /* CA signature over both public keys. */
    CuAssertIntEquals(tc, NAION448_OK, naion448_sign_keypair(&ca, csm_seed_ca));
    CuAssertIntEquals(tc, NAIONMIX_OK,
                      naionmix_ca_sign(casig, server.ed_public_key,
                                       server.static_xpk, csm_seed_ca));
    assert_hex_mix(tc, vec_mix_ca_sig, casig, 114, "ca_signature vector mismatch");

    /* Derived mode. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_encrypt(&client, msg, 16, pkt,
                                                  sizeof(pkt), &plen));
    CuAssertIntEquals(tc, 267, (int) plen);
    assert_hex_mix(tc, vec_mix_c2s_derived, pkt, plen, "c2s_derived vector mismatch");
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_decrypt(&server, pkt, plen, out,
                                                  sizeof(out), &olen));
    CuAssertIntEquals(tc, 16, (int) olen);
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_encrypt(&server, msg, 16, pkt,
                                                  sizeof(pkt), &plen));
    CuAssertIntEquals(tc, 178, (int) plen);
    assert_hex_mix(tc, vec_mix_s2c_derived, pkt, plen, "s2c_derived vector mismatch");
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_decrypt(&client, pkt, plen, out,
                                                  sizeof(out), &olen));

    /* Random mode (fresh pair, so the RNG order matches the recorded set). */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_create(&server, csm_seed_b));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_create(&client, csm_seed_a,
                                                 server.ed_public_key,
                                                 server.static_xpk));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_encrypt_ex(&client, msg, 16, pkt,
                                                     sizeof(pkt), &plen,
                                                     NAIONMIX_CSM_NONCE_RANDOM));
    CuAssertIntEquals(tc, 291, (int) plen);
    assert_hex_mix(tc, vec_mix_c2s_random, pkt, plen, "c2s_random vector mismatch");
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_decrypt_ex(&server, pkt, plen, out,
                                                     sizeof(out), &olen,
                                                     NAIONMIX_CSM_NONCE_RANDOM));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_server_encrypt_ex(&server, msg, 16, pkt,
                                                     sizeof(pkt), &plen,
                                                     NAIONMIX_CSM_NONCE_RANDOM));
    CuAssertIntEquals(tc, 202, (int) plen);
    assert_hex_mix(tc, vec_mix_s2c_random, pkt, plen, "s2c_random vector mismatch");
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_client_decrypt_ex(&client, pkt, plen, out,
                                                     sizeof(out), &olen,
                                                     NAIONMIX_CSM_NONCE_RANDOM));

    /* CA handshake. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_ca_server_create(&ca_server, csm_seed_b, casig));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_ca_client_create(&ca_client, csm_seed_a,
                                                    ca.public_key));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_ca_handshake_response(&ca_server, m1,
                                                         sizeof(m1), &mlen));
    CuAssertIntEquals(tc, 203, (int) mlen);
    assert_hex_mix(tc, vec_mix_ca_cert, m1, mlen, "ca_cert vector mismatch");
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_ca_handshake_verify(&ca_client, m1, mlen));

    /* SESSION. */
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_server_create(&sess_server, csm_seed_b, casig));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_client_create(&sess_client, csm_seed_a,
                                                      ca.public_key));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_client_hello(&sess_client, hello));
    assert_hex_mix(tc, vec_mix_sess_hello, hello, sizeof(hello),
                   "session_client_hello vector mismatch");
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_server_handshake(&sess_server, hello, resp,
                                                         sizeof(resp), &resp_len));
    CuAssertIntEquals(tc, 349, (int) resp_len);
    assert_hex_mix(tc, vec_mix_sess_resp, resp, resp_len,
                   "session_server_response vector mismatch");
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_client_finish(&sess_client, resp, resp_len));
    assert_hex_mix(tc, vec_mix_sess_key, sess_client.session_aead_key, 32,
                   "session_aead_key vector mismatch");
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_client_encrypt(&sess_client, msg, 16, pkt,
                                                       sizeof(pkt), &plen));
    CuAssertIntEquals(tc, 170, (int) plen);
    assert_hex_mix(tc, vec_mix_sess_c2s, pkt, plen, "session_c2s vector mismatch");
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_server_decrypt(&sess_server, pkt, plen, out,
                                                       sizeof(out), &olen));
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_server_encrypt(&sess_server, msg, 16, pkt,
                                                       sizeof(pkt), &plen));
    CuAssertIntEquals(tc, 170, (int) plen);
    assert_hex_mix(tc, vec_mix_sess_s2c, pkt, plen, "session_s2c vector mismatch");
    CuAssertIntEquals(tc, NAIONMIX_CSM_OK,
                      naionmix_csm_sess_client_decrypt(&sess_client, pkt, plen, out,
                                                       sizeof(out), &olen));

    naion_set_random_provider(NULL);
    (void) hex;
}

CuSuite *TestNaionmixSuite(void) {
    CuSuite *suite = CuSuiteNew();

    SUITE_ADD_TEST(suite, test_naionmix_static_key_derivation);
    SUITE_ADD_TEST(suite, test_naionmix_ca_sign_helper);
    SUITE_ADD_TEST(suite, test_naionmix_csm_create_wipe);
    SUITE_ADD_TEST(suite, test_naionmix_csm_roundtrip);
    SUITE_ADD_TEST(suite, test_naionmix_csm_nonce_modes);
    SUITE_ADD_TEST(suite, test_naionmix_csm_sizes_and_budget);
    SUITE_ADD_TEST(suite, test_naionmix_csm_tamper);
    SUITE_ADD_TEST(suite, test_naionmix_csm_wrong_static_key);
    SUITE_ADD_TEST(suite, test_naionmix_csm_state_errors);
    SUITE_ADD_TEST(suite, test_naionmix_csm_arguments);
    SUITE_ADD_TEST(suite, test_naionmix_csm_ca_flow);
    SUITE_ADD_TEST(suite, test_naionmix_csm_sess_flow);
    SUITE_ADD_TEST(suite, test_naionmix_csm_sess_rejects);
    SUITE_ADD_TEST(suite, test_naionmix_csm_coexistence);
    SUITE_ADD_TEST(suite, test_naionmix_csm_vectors);

    return suite;
}
