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

    return suite;
}
