/*
 * naionmix.h - the hybrid CSM variant: Ed448 identity signatures with
 * X25519 key exchange (plan08, option M1).
 *
 * "mix" means the two roles sit on two different curves: every packet is
 * signed with an Ed448 identity key and every Diffie-Hellman exchange runs
 * on X25519.  It is NOT the M3 meaning of "hybrid" (running two algorithms
 * side by side and combining them); each task uses exactly one curve.
 *
 * Wire format, KDF labels and sizes: see PROTOCOL.md, "naionmix variant".
 * The packet logic is the shared engine of csm_core.h, instantiated here
 * with NAION_CSM_PROV_STATIC_X_SEPARATE = 1: the static key-exchange key
 * cannot be derived from the Ed448 identity key, so it is derived from the
 * identity seed (label "naionmix.csm.key") and its public half travels
 * next to the identity public key.
 *
 * Usage: include naion.h and naion448.h first (their public functions feed
 * this header), define NAIONMIX_IMPLEMENTATION in exactly one translation
 * unit, and link the implementations of both base headers (ccl.c does all
 * of this).
 */
#ifndef NAIONMIX_H
#define NAIONMIX_H

#include <stddef.h>
#include <stdint.h>

#include "naion.h"
#include "naion448.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- primitive sizes ---------------------------------------------------- */

#define naionmix_SEEDBYTES 32U

/* Ed448 identity signatures (RFC 8032, no prehash, no context). */
#define naionmix_sign_PUBLICKEYBYTES naion448_sign_PUBLICKEYBYTES   /* 57 */
#define naionmix_sign_BYTES          naion448_sign_BYTES            /* 114 */
/* The CSM structs store "public key || secret key" (57 + 57) so signing
 * never re-derives the public key (plan08 D5). */
#define naionmix_sign_SECRETKEYBYTES 114U

/* X25519 key exchange (RFC 7748). */
#define naionmix_x_PUBLICKEYBYTES naion_scalarmult_curve25519_BYTES /* 32 */
#define naionmix_x_SECRETKEYBYTES naion_scalarmult_curve25519_SCALARBYTES /* 32 */

enum {
    NAIONMIX_OK = 0,
    NAIONMIX_ERR_VERIFY = 1,
    NAIONMIX_ERR_INVALID_KEY = 2,
    NAIONMIX_ERR_INVALID_ARGUMENT = -1,
    NAIONMIX_ERR_RANDOM_PROVIDER = -2,
    NAIONMIX_ERR_CRYPTO = -3
};

/* Static key-exchange pair of one node, derived from its identity seed:
 *   static_xsk = SHAKE256("naionmix.csm.key" || seed)[0..32)
 *   static_xpk = X25519(static_xsk, base point)
 * A server hands static_xpk to its CA together with the identity public
 * key (see naionmix_ca_sign). */
int32_t naionmix_static_x_public_key(
    uint8_t xpk[naionmix_x_PUBLICKEYBYTES],
    const uint8_t seed[naionmix_SEEDBYTES]);

/* Offline CA helper: an Ed448 signature of the CA over
 * server_ed_pk || server_xpk (89 bytes).  naion and naion448 have no such
 * function because their CA signs only the identity public key; here the
 * two public keys form one message, and this helper keeps callers from
 * dropping either half. */
int32_t naionmix_ca_sign(
    uint8_t ca_signature[naionmix_sign_BYTES],
    const uint8_t server_ed_pk[naionmix_sign_PUBLICKEYBYTES],
    const uint8_t server_xpk[naionmix_x_PUBLICKEYBYTES],
    const uint8_t ca_seed[naionmix_SEEDBYTES]);

/* ========================================================================= */
/* CSM - the shared protocol engines instantiated with the hybrid provider   */
/* (identical wire logic to naion's CSM, see PROTOCOL.md)                    */
/* ========================================================================= */

enum {
    NAIONMIX_CSM_OK = 0,
    NAIONMIX_CSM_ERR_INVALID_ARGUMENT = -1,
    NAIONMIX_CSM_ERR_BUFFER_TOO_SMALL = -2,
    NAIONMIX_CSM_ERR_CRYPTO = -3,
    NAIONMIX_CSM_ERR_VERIFY_FAILED = -4,
    NAIONMIX_CSM_ERR_STATE = -5,
    NAIONMIX_CSM_ERR_RANDOM_PROVIDER = -6,
    NAIONMIX_CSM_ERR_NO_DATA = -7
};

/* The c2s plaintext prefix carries both public keys of the client. */
#define NAIONMIX_CSM_CLIENT_PK_BYTES \
    (naionmix_sign_PUBLICKEYBYTES + naionmix_x_PUBLICKEYBYTES)  /* 89 */
#define NAIONMIX_CSM_MAX_UDP_DATAGRAM_BYTES 1024U

/* nonce_mode has the same meaning as in naion_csm_*_ex(). */
#define NAIONMIX_CSM_NONCE_DERIVED 0
#define NAIONMIX_CSM_NONCE_RANDOM  1

#define NAIONMIX_CSM_NONCE_FIELD_BYTES(mode) \
    (((mode) != 0) ? (naion_aead_xchacha20poly1305_ietf_NPUBBYTES) : 0U)
#define NAIONMIX_CSM_PACKET_OVERHEAD_EX(mode) \
    (naionmix_sign_BYTES + naionmix_x_PUBLICKEYBYTES + \
     NAIONMIX_CSM_NONCE_FIELD_BYTES(mode) + naion_aead_xchacha20poly1305_ietf_ABYTES)
#define NAIONMIX_CSM_MAX_CLIENT_PAYLOAD_BYTES_EX(mode) \
    (NAIONMIX_CSM_MAX_UDP_DATAGRAM_BYTES - NAIONMIX_CSM_PACKET_OVERHEAD_EX(mode) - \
     NAIONMIX_CSM_CLIENT_PK_BYTES)
#define NAIONMIX_CSM_MAX_SERVER_PAYLOAD_BYTES_EX(mode) \
    (NAIONMIX_CSM_MAX_UDP_DATAGRAM_BYTES - NAIONMIX_CSM_PACKET_OVERHEAD_EX(mode))

#define NAIONMIX_CSM_PACKET_OVERHEAD \
    NAIONMIX_CSM_PACKET_OVERHEAD_EX(NAIONMIX_CSM_NONCE_RANDOM)
#define NAIONMIX_CSM_MAX_CLIENT_PAYLOAD_BYTES \
    NAIONMIX_CSM_MAX_CLIENT_PAYLOAD_BYTES_EX(NAIONMIX_CSM_NONCE_RANDOM)
#define NAIONMIX_CSM_MAX_SERVER_PAYLOAD_BYTES \
    NAIONMIX_CSM_MAX_SERVER_PAYLOAD_BYTES_EX(NAIONMIX_CSM_NONCE_RANDOM)
#define NAIONMIX_CSM_COMPACT_PACKET_OVERHEAD \
    NAIONMIX_CSM_PACKET_OVERHEAD_EX(NAIONMIX_CSM_NONCE_DERIVED)
#define NAIONMIX_CSM_COMPACT_MAX_CLIENT_PAYLOAD_BYTES \
    NAIONMIX_CSM_MAX_CLIENT_PAYLOAD_BYTES_EX(NAIONMIX_CSM_NONCE_DERIVED)
#define NAIONMIX_CSM_COMPACT_MAX_SERVER_PAYLOAD_BYTES \
    NAIONMIX_CSM_MAX_SERVER_PAYLOAD_BYTES_EX(NAIONMIX_CSM_NONCE_DERIVED)

/* ---- Layer 3: CSM ------------------------------------------------------- */

/* The cached peer static key: x holds the transported X25519 public key,
 * source the identity public key it arrived with. */
typedef struct naionmix_csm_x_cache {
    uint8_t x[naionmix_x_PUBLICKEYBYTES];
    uint8_t source[naionmix_sign_PUBLICKEYBYTES];
    int valid;
} naionmix_csm_x_cache;

typedef struct naionmix_csm_client {
    uint8_t ed_seed[naionmix_SEEDBYTES];
    uint8_t ed_secret_key[naionmix_sign_SECRETKEYBYTES];  /* pk || sk (D5) */
    uint8_t ed_public_key[naionmix_sign_PUBLICKEYBYTES];
    uint8_t static_xpk[naionmix_x_PUBLICKEYBYTES];
    uint8_t static_xsk[naionmix_x_SECRETKEYBYTES];
    uint8_t server_ed_public_key[naionmix_sign_PUBLICKEYBYTES];
    naionmix_csm_x_cache server_x_cache;
} naionmix_csm_client;

typedef struct naionmix_csm_server {
    uint8_t ed_seed[naionmix_SEEDBYTES];
    uint8_t ed_secret_key[naionmix_sign_SECRETKEYBYTES];  /* pk || sk (D5) */
    uint8_t ed_public_key[naionmix_sign_PUBLICKEYBYTES];
    uint8_t static_xpk[naionmix_x_PUBLICKEYBYTES];
    uint8_t static_xsk[naionmix_x_SECRETKEYBYTES];
    uint8_t client_ed_public_key[naionmix_sign_PUBLICKEYBYTES];
    naionmix_csm_x_cache client_x_cache;
    int client_public_key_initialized;
} naionmix_csm_server;

int naionmix_csm_init(void);
void naionmix_csm_client_wipe(naionmix_csm_client *client);
void naionmix_csm_server_wipe(naionmix_csm_server *server);

int naionmix_csm_client_create(
    naionmix_csm_client *client,
    const uint8_t ed_seed_client[naionmix_SEEDBYTES],
    const uint8_t ed_public_key_server[naionmix_sign_PUBLICKEYBYTES],
    const uint8_t x_public_key_server[naionmix_x_PUBLICKEYBYTES]
);

int naionmix_csm_server_create(
    naionmix_csm_server *server,
    const uint8_t ed_seed_server[naionmix_SEEDBYTES]
);

size_t naionmix_csm_client_encrypt_size(size_t plaintext_len);
size_t naionmix_csm_client_encrypt_size_ex(size_t plaintext_len, int nonce_mode);
size_t naionmix_csm_client_decrypt_max_plaintext_size(size_t packet_len);
size_t naionmix_csm_client_decrypt_max_plaintext_size_ex(size_t packet_len, int nonce_mode);
size_t naionmix_csm_server_encrypt_size(size_t plaintext_len);
size_t naionmix_csm_server_encrypt_size_ex(size_t plaintext_len, int nonce_mode);
size_t naionmix_csm_server_decrypt_max_plaintext_size(size_t packet_len);
size_t naionmix_csm_server_decrypt_max_plaintext_size_ex(size_t packet_len, int nonce_mode);

int naionmix_csm_client_encrypt(
    const naionmix_csm_client *client,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len
);
int naionmix_csm_client_encrypt_ex(
    const naionmix_csm_client *client,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len,
    int nonce_mode
);

int naionmix_csm_client_decrypt(
    const naionmix_csm_client *client,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len
);
int naionmix_csm_client_decrypt_ex(
    const naionmix_csm_client *client,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len,
    int nonce_mode
);

int naionmix_csm_server_decrypt(
    naionmix_csm_server *server,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len
);
int naionmix_csm_server_decrypt_ex(
    naionmix_csm_server *server,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len,
    int nonce_mode
);

int naionmix_csm_server_encrypt(
    const naionmix_csm_server *server,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len
);
int naionmix_csm_server_encrypt_ex(
    const naionmix_csm_server *server,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len,
    int nonce_mode
);

/* ----- CSM-CA: one-step CA certificate handshake ----- */

/* m1 = server_ed_pk(57) || server_xpk(32) || ca_signature(114); the CA
 * signature covers the first 89 bytes (both public keys). */
#define NAIONMIX_CSM_CA_CERT_BYTES \
    (NAIONMIX_CSM_CLIENT_PK_BYTES + naionmix_sign_BYTES)

typedef struct naionmix_csm_ca_client {
    uint8_t ed_seed[naionmix_SEEDBYTES];
    uint8_t ed_secret_key[naionmix_sign_SECRETKEYBYTES];  /* pk || sk (D5) */
    uint8_t ed_public_key[naionmix_sign_PUBLICKEYBYTES];
    uint8_t static_xpk[naionmix_x_PUBLICKEYBYTES];
    uint8_t static_xsk[naionmix_x_SECRETKEYBYTES];
    uint8_t ca_ed_public_key[naionmix_sign_PUBLICKEYBYTES];     /* built-in CA public key */
    uint8_t server_ed_public_key[naionmix_sign_PUBLICKEYBYTES]; /* learnt from handshake */
    naionmix_csm_x_cache server_x_cache;
    int server_key_verified;
} naionmix_csm_ca_client;

typedef struct naionmix_csm_ca_server {
    uint8_t ed_seed[naionmix_SEEDBYTES];
    uint8_t ed_secret_key[naionmix_sign_SECRETKEYBYTES];  /* pk || sk (D5) */
    uint8_t ed_public_key[naionmix_sign_PUBLICKEYBYTES];
    uint8_t static_xpk[naionmix_x_PUBLICKEYBYTES];
    uint8_t static_xsk[naionmix_x_SECRETKEYBYTES];
    uint8_t ca_signature[naionmix_sign_BYTES];  /* precomputed over both public keys */
    uint8_t client_ed_public_key[naionmix_sign_PUBLICKEYBYTES]; /* learnt from first CSM packet */
    naionmix_csm_x_cache client_x_cache;
    int client_key_verified;
} naionmix_csm_ca_server;

int naionmix_csm_ca_client_create(naionmix_csm_ca_client *client,
                                  const uint8_t ed_seed[naionmix_SEEDBYTES],
                                  const uint8_t ca_ed_pk[naionmix_sign_PUBLICKEYBYTES]);
int naionmix_csm_ca_server_create(naionmix_csm_ca_server *server,
                                  const uint8_t ed_seed[naionmix_SEEDBYTES],
                                  const uint8_t ca_signature[naionmix_sign_BYTES]);

size_t naionmix_csm_ca_handshake_response_size(void);
int naionmix_csm_ca_handshake_response(const naionmix_csm_ca_server *server,
                                       uint8_t out_m1[NAIONMIX_CSM_CA_CERT_BYTES],
                                       size_t out_cap, size_t *out_len);
int naionmix_csm_ca_handshake_verify(naionmix_csm_ca_client *client,
                                     const uint8_t *m1, size_t m1_len);

size_t naionmix_csm_ca_client_encrypt_size(size_t plaintext_len);
size_t naionmix_csm_ca_client_encrypt_size_ex(size_t plaintext_len, int nonce_mode);
size_t naionmix_csm_ca_client_decrypt_max_plaintext_size(size_t packet_len);
size_t naionmix_csm_ca_client_decrypt_max_plaintext_size_ex(size_t packet_len, int nonce_mode);
size_t naionmix_csm_ca_server_encrypt_size(size_t plaintext_len);
size_t naionmix_csm_ca_server_encrypt_size_ex(size_t plaintext_len, int nonce_mode);
size_t naionmix_csm_ca_server_decrypt_max_plaintext_size(size_t packet_len);
size_t naionmix_csm_ca_server_decrypt_max_plaintext_size_ex(size_t packet_len, int nonce_mode);

int naionmix_csm_ca_client_encrypt(naionmix_csm_ca_client *client,
                                   const uint8_t *plaintext, size_t plaintext_len,
                                   uint8_t *out, size_t out_cap, size_t *out_len);
int naionmix_csm_ca_client_encrypt_ex(naionmix_csm_ca_client *client,
                                      const uint8_t *plaintext, size_t plaintext_len,
                                      uint8_t *out, size_t out_cap, size_t *out_len,
                                      int nonce_mode);
int naionmix_csm_ca_client_decrypt(const naionmix_csm_ca_client *client,
                                   const uint8_t *packet, size_t packet_len,
                                   uint8_t *out, size_t out_cap, size_t *out_len);
int naionmix_csm_ca_client_decrypt_ex(const naionmix_csm_ca_client *client,
                                      const uint8_t *packet, size_t packet_len,
                                      uint8_t *out, size_t out_cap, size_t *out_len,
                                      int nonce_mode);
int naionmix_csm_ca_server_encrypt(const naionmix_csm_ca_server *server,
                                   const uint8_t *plaintext, size_t plaintext_len,
                                   uint8_t *out, size_t out_cap, size_t *out_len);
int naionmix_csm_ca_server_encrypt_ex(const naionmix_csm_ca_server *server,
                                      const uint8_t *plaintext, size_t plaintext_len,
                                      uint8_t *out, size_t out_cap, size_t *out_len,
                                      int nonce_mode);
int naionmix_csm_ca_server_decrypt(naionmix_csm_ca_server *server,
                                   const uint8_t *packet, size_t packet_len,
                                   uint8_t *out, size_t out_cap, size_t *out_len);
int naionmix_csm_ca_server_decrypt_ex(naionmix_csm_ca_server *server,
                                      const uint8_t *packet, size_t packet_len,
                                      uint8_t *out, size_t out_cap, size_t *out_len,
                                      int nonce_mode);
void naionmix_csm_ca_client_wipe(naionmix_csm_ca_client *client);
void naionmix_csm_ca_server_wipe(naionmix_csm_ca_server *server);

/* ----- CSM-SESSION: ephemeral-ephemeral session DH (PFS) ----- */

/* client_hello    = xpk(32) || ed_pk(57) || sig(114)                     203
 * server_response = sxpk(32) || sig(114) || m1(203)                      349
 * m1 is the CA certificate above (identity pk + static x pk + CA sig). */
#define NAIONMIX_CSM_SESS_CLIENT_HELLO_BYTES    203U
#define NAIONMIX_CSM_SESS_SERVER_RESPONSE_BYTES 349U

#define NAIONMIX_CSM_SESS_SESSION_XSK_BYTES  naionmix_x_SECRETKEYBYTES
#define NAIONMIX_CSM_SESS_SESSION_XPK_BYTES  naionmix_x_PUBLICKEYBYTES
#define NAIONMIX_CSM_SESS_SESSION_SHARED_BYTES  naionmix_x_PUBLICKEYBYTES
#define NAIONMIX_CSM_SESS_SESSION_AEAD_KEY_BYTES \
    naion_aead_xchacha20poly1305_ietf_KEYBYTES

/* per-packet overhead = sig(114) + nonce(24) + mac(16) = 154 */
#define NAIONMIX_CSM_SESS_PACKET_OVERHEAD \
    (naionmix_sign_BYTES + naion_aead_xchacha20poly1305_ietf_NPUBBYTES + \
     naion_aead_xchacha20poly1305_ietf_ABYTES)

#define NAIONMIX_CSM_SESS_MAX_UDP_DATAGRAM_BYTES   1024U
#define NAIONMIX_CSM_SESS_MAX_CLIENT_PAYLOAD_BYTES \
    (NAIONMIX_CSM_SESS_MAX_UDP_DATAGRAM_BYTES - NAIONMIX_CSM_SESS_PACKET_OVERHEAD)
#define NAIONMIX_CSM_SESS_MAX_SERVER_PAYLOAD_BYTES \
    (NAIONMIX_CSM_SESS_MAX_UDP_DATAGRAM_BYTES - NAIONMIX_CSM_SESS_PACKET_OVERHEAD)

typedef struct naionmix_csm_sess_client {
    /* identity keys (Ed448) */
    uint8_t ed_seed[naionmix_SEEDBYTES];
    uint8_t ed_secret_key[naionmix_sign_SECRETKEYBYTES];  /* pk || sk (D5) */
    uint8_t ed_public_key[naionmix_sign_PUBLICKEYBYTES];

    /* CA trust anchor */
    uint8_t ca_ed_public_key[naionmix_sign_PUBLICKEYBYTES];

    /* server identity learnt from the handshake */
    uint8_t server_ed_public_key[naionmix_sign_PUBLICKEYBYTES];

    /* ephemeral session X25519 key pair + derived AEAD key */
    uint8_t client_session_xsk[NAIONMIX_CSM_SESS_SESSION_XSK_BYTES];
    uint8_t client_session_xpk[NAIONMIX_CSM_SESS_SESSION_XPK_BYTES];
    uint8_t server_session_xpk[NAIONMIX_CSM_SESS_SESSION_XPK_BYTES];
    uint8_t session_aead_key[NAIONMIX_CSM_SESS_SESSION_AEAD_KEY_BYTES];

    int handshake_complete;  /* 0 = not finished, 1 = ready for traffic */
} naionmix_csm_sess_client;

typedef struct naionmix_csm_sess_server {
    /* identity keys (Ed448) */
    uint8_t ed_seed[naionmix_SEEDBYTES];
    uint8_t ed_secret_key[naionmix_sign_SECRETKEYBYTES];  /* pk || sk (D5) */
    uint8_t ed_public_key[naionmix_sign_PUBLICKEYBYTES];

    /* static X25519 pair: the certificate inside SERVER_RESPONSE carries
     * the public half next to the identity public key */
    uint8_t static_xpk[naionmix_x_PUBLICKEYBYTES];
    uint8_t static_xsk[naionmix_x_SECRETKEYBYTES];

    /* precomputed CA signature over ed_public_key || static_xpk */
    uint8_t ca_signature[naionmix_sign_BYTES];

    /* ephemeral session X25519 key pair + derived AEAD key */
    uint8_t server_session_xsk[NAIONMIX_CSM_SESS_SESSION_XSK_BYTES];
    uint8_t server_session_xpk[NAIONMIX_CSM_SESS_SESSION_XPK_BYTES];
    uint8_t client_session_xpk[NAIONMIX_CSM_SESS_SESSION_XPK_BYTES];
    uint8_t session_aead_key[NAIONMIX_CSM_SESS_SESSION_AEAD_KEY_BYTES];

    /* client identity, verified during the handshake */
    uint8_t client_ed_public_key[naionmix_sign_PUBLICKEYBYTES];

    int handshake_complete;
} naionmix_csm_sess_server;

int naionmix_csm_sess_client_create(
    naionmix_csm_sess_client *client,
    const uint8_t ed_seed[naionmix_SEEDBYTES],
    const uint8_t ca_ed_pk[naionmix_sign_PUBLICKEYBYTES]);

int naionmix_csm_sess_server_create(
    naionmix_csm_sess_server *server,
    const uint8_t ed_seed[naionmix_SEEDBYTES],
    const uint8_t ca_signature[naionmix_sign_BYTES]);

void naionmix_csm_sess_client_wipe(naionmix_csm_sess_client *client);
void naionmix_csm_sess_server_wipe(naionmix_csm_sess_server *server);

int naionmix_csm_sess_client_hello(
    naionmix_csm_sess_client *client,
    uint8_t out_client_hello[NAIONMIX_CSM_SESS_CLIENT_HELLO_BYTES]);

int naionmix_csm_sess_server_handshake(
    naionmix_csm_sess_server *server,
    const uint8_t client_hello[NAIONMIX_CSM_SESS_CLIENT_HELLO_BYTES],
    uint8_t out_m1[NAIONMIX_CSM_SESS_SERVER_RESPONSE_BYTES],
    size_t out_cap, size_t *out_len);

int naionmix_csm_sess_client_finish(
    naionmix_csm_sess_client *client,
    const uint8_t *m1, size_t m1_len);

size_t naionmix_csm_sess_client_encrypt_size(size_t plaintext_len);
size_t naionmix_csm_sess_client_decrypt_max_plaintext_size(size_t packet_len);
size_t naionmix_csm_sess_server_encrypt_size(size_t plaintext_len);
size_t naionmix_csm_sess_server_decrypt_max_plaintext_size(size_t packet_len);

int naionmix_csm_sess_client_encrypt(
    naionmix_csm_sess_client *client,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *out, size_t out_cap, size_t *out_len);

int naionmix_csm_sess_client_decrypt(
    const naionmix_csm_sess_client *client,
    const uint8_t *packet, size_t packet_len,
    uint8_t *out, size_t out_cap, size_t *out_len);

int naionmix_csm_sess_server_encrypt(
    const naionmix_csm_sess_server *server,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *out, size_t out_cap, size_t *out_len);

int naionmix_csm_sess_server_decrypt(
    naionmix_csm_sess_server *server,
    const uint8_t *packet, size_t packet_len,
    uint8_t *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* NAIONMIX_H */

#ifdef NAIONMIX_IMPLEMENTATION

#include <string.h>

/* ========================================================================= */
/* Helpers                                                                    */
/* ========================================================================= */

/* static_xsk = SHAKE256("naionmix.csm.key" || seed)[0..32),
 * static_xpk = X25519(static_xsk, base point).  Any 32-byte hash is a valid
 * X25519 secret key: the multiplication clamps the scalar internally. */
static int32_t naionmix_static_x_derive(
    uint8_t xpk[naionmix_x_PUBLICKEYBYTES],
    uint8_t xsk[naionmix_x_SECRETKEYBYTES],
    const uint8_t seed[naionmix_SEEDBYTES]) {
    static const uint8_t label[] = { 'n', 'a', 'i', 'o', 'n', 'm', 'i', 'x',
                                     '.', 'c', 's', 'm', '.', 'k', 'e', 'y' };
    uint8_t block[sizeof(label) + naionmix_SEEDBYTES];
    int32_t ret = NAIONMIX_OK;
    memcpy(block, label, sizeof(label));
    memcpy(block + sizeof(label), seed, naionmix_SEEDBYTES);
    if (naion448_shake256(xsk, naionmix_x_SECRETKEYBYTES, block, sizeof(block)) != NAION448_OK ||
        naion_scalarmult_curve25519_base(xpk, xsk) != 0) {
        ret = NAIONMIX_ERR_CRYPTO;
    }
    naion_memzero(block, sizeof(block));
    return ret;
}

int32_t naionmix_static_x_public_key(
    uint8_t xpk[naionmix_x_PUBLICKEYBYTES],
    const uint8_t seed[naionmix_SEEDBYTES]) {
    uint8_t xsk[naionmix_x_SECRETKEYBYTES];
    int32_t ret;
    if (xpk == NULL || seed == NULL) {
        return NAIONMIX_ERR_INVALID_ARGUMENT;
    }
    ret = naionmix_static_x_derive(xpk, xsk, seed);
    naion_memzero(xsk, sizeof(xsk));
    return ret;
}

int32_t naionmix_ca_sign(
    uint8_t ca_signature[naionmix_sign_BYTES],
    const uint8_t server_ed_pk[naionmix_sign_PUBLICKEYBYTES],
    const uint8_t server_xpk[naionmix_x_PUBLICKEYBYTES],
    const uint8_t ca_seed[naionmix_SEEDBYTES]) {
    uint8_t message[NAIONMIX_CSM_CLIENT_PK_BYTES];
    naion448_keypair ca;
    int32_t ret = NAIONMIX_OK;
    if (ca_signature == NULL || server_ed_pk == NULL || server_xpk == NULL ||
        ca_seed == NULL) {
        return NAIONMIX_ERR_INVALID_ARGUMENT;
    }
    memcpy(message, server_ed_pk, naionmix_sign_PUBLICKEYBYTES);
    memcpy(message + naionmix_sign_PUBLICKEYBYTES, server_xpk,
           naionmix_x_PUBLICKEYBYTES);
    if (naion448_sign_keypair(&ca, ca_seed) != NAION448_OK ||
        naion448_sign(ca_signature, &ca, message, sizeof(message)) != NAION448_OK) {
        ret = NAIONMIX_ERR_CRYPTO;
    }
    naion_memzero(&ca, sizeof(ca));
    naion_memzero(message, sizeof(message));
    return ret;
}

/* ========================================================================= */
/* CSM provider: hybrid primitives feeding the shared engine (csm_core.h)    */
/* ========================================================================= */

/* seed -> Ed448 key pair; the 114-byte secret field stores pk || sk so the
 * signing path never re-derives the public key (plan08 D5). */
static int naionmix_csm_prov_seed_keypair(
    uint8_t pk[naionmix_sign_PUBLICKEYBYTES],
    uint8_t sk[naionmix_sign_SECRETKEYBYTES],
    const uint8_t seed[naionmix_SEEDBYTES]) {
    naion448_keypair kp;
    if (naion448_sign_keypair(&kp, seed) != NAION448_OK) {
        return 1;
    }
    memcpy(pk, kp.public_key, naionmix_sign_PUBLICKEYBYTES);
    memcpy(sk, kp.public_key, naionmix_sign_PUBLICKEYBYTES);
    memcpy(sk + naionmix_sign_PUBLICKEYBYTES, kp.secret_key,
           naion448_sign_SECRETKEYBYTES);
    naion_memzero(&kp, sizeof(kp));
    return 0;
}

/* The 114-byte secret field already is the naion448_keypair layout. */
static int naionmix_csm_prov_sign_detached(
    uint8_t sig[naionmix_sign_BYTES],
    const uint8_t *msg, size_t len,
    const uint8_t sk[naionmix_sign_SECRETKEYBYTES]) {
    naion448_keypair kp;
    int32_t ret;
    memcpy(&kp, sk, sizeof(kp));
    ret = naion448_sign(sig, &kp, msg, len);
    naion_memzero(&kp, sizeof(kp));
    return (ret == NAION448_OK) ? 0 : 1;
}

static int naionmix_csm_prov_verify_detached(
    const uint8_t sig[naionmix_sign_BYTES],
    const uint8_t *msg, size_t len,
    const uint8_t pk[naionmix_sign_PUBLICKEYBYTES]) {
    return (naion448_sign_verify(sig, pk, msg, len) == NAION448_OK) ? 0 : 1;
}

/* Static key-exchange pair derived from the identity seed (D2). */
static int naionmix_csm_prov_static_x_keypair(
    uint8_t xpk[naionmix_x_PUBLICKEYBYTES],
    uint8_t xsk[naionmix_x_SECRETKEYBYTES],
    const uint8_t seed[naionmix_SEEDBYTES]) {
    return (naionmix_static_x_derive(xpk, xsk, seed) == NAIONMIX_OK) ? 0 : 1;
}

/* One-time X25519 key pair from the RNG provider (naion). */
static int naionmix_csm_prov_x_keypair(
    uint8_t xpk[naionmix_x_PUBLICKEYBYTES],
    uint8_t xsk[naionmix_x_SECRETKEYBYTES]) {
    return (naion_box_keypair(xpk, xsk) == 0) ? 0 : 1;
}

/* X25519; naion's scalarmult rejects small-order peer keys on its own, so
 * a bad static or one-time peer key fails exactly at its use (D8). */
static int naionmix_csm_prov_x_shared(
    uint8_t shared[naionmix_x_PUBLICKEYBYTES],
    const uint8_t xsk[naionmix_x_SECRETKEYBYTES],
    const uint8_t xpk[naionmix_x_PUBLICKEYBYTES]) {
    return (naion_scalarmult_curve25519(shared, xsk, xpk) == 0) ? 0 : 1;
}

/* Per-packet KDF (PROTOCOL.md, naionmix variant):
 *   out[56] = SHAKE256("naionmix.csm.kdf" || shared[32] || xpk[32])
 *   ekey = out[0..32), nonce = out[32..56) */
static int naionmix_csm_prov_packet_kdf(
    uint8_t ekey[naion_aead_xchacha20poly1305_ietf_KEYBYTES],
    uint8_t nonce[naion_aead_xchacha20poly1305_ietf_NPUBBYTES],
    const uint8_t shared[naionmix_x_PUBLICKEYBYTES],
    const uint8_t xpk[naionmix_x_PUBLICKEYBYTES]) {
    static const uint8_t label[] = { 'n', 'a', 'i', 'o', 'n', 'm', 'i', 'x',
                                     '.', 'c', 's', 'm', '.', 'k', 'd', 'f' };
    uint8_t block[sizeof(label) + naionmix_x_PUBLICKEYBYTES + naionmix_x_PUBLICKEYBYTES];
    uint8_t out[56];
    memcpy(block, label, sizeof(label));
    memcpy(block + sizeof(label), shared, naionmix_x_PUBLICKEYBYTES);
    memcpy(block + sizeof(label) + naionmix_x_PUBLICKEYBYTES, xpk,
           naionmix_x_PUBLICKEYBYTES);
    if (naion448_shake256(out, sizeof(out), block, sizeof(block)) != NAION448_OK) {
        naion_memzero(block, sizeof(block));
        return 1;
    }
    memcpy(ekey, out, naion_aead_xchacha20poly1305_ietf_KEYBYTES);
    memcpy(nonce, out + naion_aead_xchacha20poly1305_ietf_KEYBYTES,
           naion_aead_xchacha20poly1305_ietf_NPUBBYTES);
    naion_memzero(out, sizeof(out));
    naion_memzero(block, sizeof(block));
    return 0;
}

/* Session KDF (PROTOCOL.md, naionmix variant):
 *   aead_key[32] = SHAKE256("naionmix.sess.kdf" || shared[32] ||
 *                           client_xpk[32] || server_xpk[32])[0..32) */
static int naionmix_csm_prov_session_kdf(
    uint8_t key[naion_aead_xchacha20poly1305_ietf_KEYBYTES],
    const uint8_t shared[naionmix_x_PUBLICKEYBYTES],
    const uint8_t client_xpk[naionmix_x_PUBLICKEYBYTES],
    const uint8_t server_xpk[naionmix_x_PUBLICKEYBYTES]) {
    static const uint8_t label[] = { 'n', 'a', 'i', 'o', 'n', 'm', 'i', 'x',
                                     '.', 's', 'e', 's', 's', '.', 'k', 'd', 'f' };
    uint8_t block[sizeof(label) + 3U * naionmix_x_PUBLICKEYBYTES];
    memcpy(block, label, sizeof(label));
    memcpy(block + sizeof(label), shared, naionmix_x_PUBLICKEYBYTES);
    memcpy(block + sizeof(label) + naionmix_x_PUBLICKEYBYTES, client_xpk,
           naionmix_x_PUBLICKEYBYTES);
    memcpy(block + sizeof(label) + 2U * naionmix_x_PUBLICKEYBYTES, server_xpk,
           naionmix_x_PUBLICKEYBYTES);
    if (naion448_shake256(key, naion_aead_xchacha20poly1305_ietf_KEYBYTES,
                          block, sizeof(block)) != NAION448_OK) {
        naion_memzero(block, sizeof(block));
        return 1;
    }
    naion_memzero(block, sizeof(block));
    return 0;
}

#define NAION_CSM_SYM(x)      naionmix_csm_##x
#define NAION_CSM_CONST(x)    NAIONMIX_CSM_##x
#define NAION_CSM_PROV(x)     naionmix_csm_prov_##x
#define NAION_CSM_LEVEL       5
#define NAION_CSM_PROV_STATIC_X_SEPARATE 1
#define NAION_CSM_PROV_SEED_BYTES     naionmix_SEEDBYTES
#define NAION_CSM_PROV_SIGN_PK_BYTES  naionmix_sign_PUBLICKEYBYTES
#define NAION_CSM_PROV_SIGN_SK_BYTES  naionmix_sign_SECRETKEYBYTES
#define NAION_CSM_PROV_SIGN_BYTES     naionmix_sign_BYTES
#define NAION_CSM_PROV_X_PK_BYTES     naionmix_x_PUBLICKEYBYTES
#define NAION_CSM_PROV_X_SK_BYTES     naionmix_x_SECRETKEYBYTES
/* The engine calls malloc/free; like naion448.h, the stdlib include comes
 * along here instead of relying on naion.h's implementation block. */
#include <stdlib.h>
#include "csm_core.h"
#undef NAION_CSM_SYM
#undef NAION_CSM_CONST
#undef NAION_CSM_PROV
#undef NAION_CSM_LEVEL
#undef NAION_CSM_PROV_STATIC_X_SEPARATE
#undef NAION_CSM_PROV_SEED_BYTES
#undef NAION_CSM_PROV_SIGN_PK_BYTES
#undef NAION_CSM_PROV_SIGN_SK_BYTES
#undef NAION_CSM_PROV_SIGN_BYTES
#undef NAION_CSM_PROV_X_PK_BYTES
#undef NAION_CSM_PROV_X_SK_BYTES

#endif /* NAIONMIX_IMPLEMENTATION */
