/*
 * csm_core.h - shared CSM protocol engine (implementation only, no guard).
 *
 * This file implements the CSM (Layer 3), CSM-CA (Layer 4) and CSM-SESSION
 * (Layer 5) packet engines.  It is curve-agnostic: the including provider
 * supplies the signature / key-exchange primitives through provider macros.
 *
 * A provider header must define all of the following macros inside its
 * implementation section, include this file once, then #undef them again:
 *
 *   NAION_CSM_SYM(x)    public symbols (functions and struct types)
 *   NAION_CSM_CONST(x)  public constants (enum values and size macros)
 *   NAION_CSM_PROV(x)   provider primitive functions (static, see below)
 *   NAION_CSM_LEVEL     3 = CSM, 4 = + CSM-CA, 5 = + CSM-SESSION
 *   NAION_CSM_PROV_SEED_BYTES     identity seed length
 *   NAION_CSM_PROV_SIGN_PK_BYTES  identity (signature) public key length
 *   NAION_CSM_PROV_SIGN_SK_BYTES  identity secret key length
 *   NAION_CSM_PROV_SIGN_BYTES     detached signature length
 *   NAION_CSM_PROV_X_PK_BYTES     key-exchange public key length
 *   NAION_CSM_PROV_X_SK_BYTES     key-exchange secret key length
 *
 * The provider must also declare these public constants itself so that the
 * engine's NAION_CSM_CONST(x) references resolve:
 *   OK, ERR_INVALID_ARGUMENT, ERR_BUFFER_TOO_SMALL, ERR_CRYPTO,
 *   ERR_VERIFY_FAILED, ERR_STATE, ERR_RANDOM_PROVIDER, ERR_NO_DATA,
 *   NONCE_DERIVED, NONCE_RANDOM, NONCE_FIELD_BYTES(mode),
 *   PACKET_OVERHEAD_EX(mode), CLIENT_PK_BYTES (CA only: CA_CERT_BYTES,
 *   SESSION only: SESS_CLIENT_HELLO_BYTES, SESS_SERVER_RESPONSE_BYTES,
 *   SESS_PACKET_OVERHEAD).
 *
 * Provider primitives (all return 0 on success, nonzero on failure):
 *   NAION_CSM_PROV(seed_keypair)(pk, sk, seed)        identity key pair
 *   NAION_CSM_PROV(sign_detached)(sig, msg, len, sk)  detached signature
 *   NAION_CSM_PROV(verify_detached)(sig, msg, len, pk)
 *   NAION_CSM_PROV(pk_to_x)(xpk, pk)                  identity pk -> x pk
 *   NAION_CSM_PROV(sk_to_x)(xsk, sk)                  identity sk -> x sk
 *   NAION_CSM_PROV(x_keypair)(xpk, xsk)               one-time x key pair
 *   NAION_CSM_PROV(x_shared)(shared, xsk, xpk)        key exchange
 *   NAION_CSM_PROV(packet_kdf)(ekey, nonce, shared, xpk)
 *   NAION_CSM_PROV(session_kdf)(key, shared, client_xpk, server_xpk)
 *
 * A provider whose key-exchange key cannot be derived from the identity key
 * (a hybrid: identity signatures on one curve, key exchange on another, e.g.
 * naionmix = Ed448 + X25519) may define NAION_CSM_PROV_STATIC_X_SEPARATE to
 * 1 before including this file.  The engine then:
 *   - requires one more provider primitive,
 *       NAION_CSM_PROV(static_x_keypair)(xpk, xsk, seed)  static key pair
 *     derived from the identity seed, and stops using pk_to_x / sk_to_x;
 *   - transports the static public key next to the identity public key: it
 *     becomes an extra client_create parameter, part of the c2s plaintext
 *     prefix (CSM_CORE_CLIENT_ID_BYTES = identity pk + static x pk) and part
 *     of the CA certificate (the CA signs both public keys);
 *   - keeps the peer's static key in the same x cache, filled from the
 *     transported bytes instead of a conversion.
 * When the macro is not defined (or 0), everything below preprocesses to
 * exactly the code of the single-curve providers.
 *
 * The symmetric layer comes from naion.h (XChaCha20-Poly1305 AEAD), so the
 * AEAD key (32), nonce (24) and MAC (16) sizes are fixed for every provider.
 *
 * Every symbol below, including static helpers, is built through the prefix
 * macros so that one translation unit can host several providers.
 */

/* Internal size aliases; undefined again at the bottom of this file. */
#define CSM_CORE_SEED_BYTES     NAION_CSM_PROV_SEED_BYTES
#define CSM_CORE_ED_PK_BYTES    NAION_CSM_PROV_SIGN_PK_BYTES
#define CSM_CORE_ED_SK_BYTES    NAION_CSM_PROV_SIGN_SK_BYTES
#define CSM_CORE_SIGN_BYTES     NAION_CSM_PROV_SIGN_BYTES
#define CSM_CORE_X_PK_BYTES     NAION_CSM_PROV_X_PK_BYTES
#define CSM_CORE_X_SK_BYTES     NAION_CSM_PROV_X_SK_BYTES
#define CSM_CORE_NONCE_BYTES    naion_aead_xchacha20poly1305_ietf_NPUBBYTES
#define CSM_CORE_MAC_BYTES      naion_aead_xchacha20poly1305_ietf_ABYTES
#define CSM_CORE_AEAD_KEY_BYTES naion_aead_xchacha20poly1305_ietf_KEYBYTES
#if NAION_CSM_PROV_STATIC_X_SEPARATE
/* The c2s plaintext prefix carries the identity public key followed by the
 * transported static key-exchange public key. */
#define CSM_CORE_CLIENT_ID_BYTES (CSM_CORE_ED_PK_BYTES + CSM_CORE_X_PK_BYTES)
#else
#define CSM_CORE_CLIENT_ID_BYTES CSM_CORE_ED_PK_BYTES
#endif

#if NAION_CSM_LEVEL >= 3

static int NAION_CSM_SYM(internal_randombytes)(uint8_t *buf, size_t size) {
    naion_random_provider_fn provider;
    if (buf == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (size == 0U) {
        return NAION_CSM_CONST(OK);
    }
    provider = naion_get_random_provider();
    if (provider == NULL) {
        return NAION_CSM_CONST(ERR_RANDOM_PROVIDER);
    }
    provider(buf, size);
    return NAION_CSM_CONST(OK);
}

/* Length of the nonce field inside the packet: 24 bytes in random mode, none
 * in derived (compact) mode. */
static size_t NAION_CSM_SYM(internal_nonce_field_bytes)(int nonce_mode) {
    return (nonce_mode != 0) ? (size_t) CSM_CORE_NONCE_BYTES : 0U;
}

/*
 * Derive this packet's AEAD key and nonce from the key-exchange shared
 * secret.  The provider KDF decides what enters the derivation; the packet's
 * one-time x public key (== the AEAD AAD) is handed over for that purpose.
 * CSM generates a fresh one-time x key pair for every packet, so shared,
 * ekey and nonce are unique for each packet.
 */
static int NAION_CSM_SYM(internal_derive)(
    const uint8_t peer_xpk[CSM_CORE_X_PK_BYTES],
    const uint8_t self_xsk[CSM_CORE_X_SK_BYTES],
    const uint8_t aad[CSM_CORE_X_PK_BYTES],
    uint8_t ekey[CSM_CORE_AEAD_KEY_BYTES],
    uint8_t nonce[CSM_CORE_NONCE_BYTES]
) {
    uint8_t shared[CSM_CORE_X_PK_BYTES];
    int ret;
    if (NAION_CSM_PROV(x_shared)(shared, self_xsk, peer_xpk) != 0) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    ret = NAION_CSM_PROV(packet_kdf)(ekey, nonce, shared, aad);
    naion_memzero(shared, sizeof(shared));
    return (ret == 0) ? NAION_CSM_CONST(OK) : NAION_CSM_CONST(ERR_CRYPTO);
}

static int NAION_CSM_SYM(internal_seal)(
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t peer_xpk[CSM_CORE_X_PK_BYTES],
    const uint8_t self_xsk[CSM_CORE_X_SK_BYTES],
    const uint8_t aad[CSM_CORE_X_PK_BYTES],
    uint8_t *out_nonce_cipher,
    int nonce_mode
) {
    int ret;
    size_t nonce_field = NAION_CSM_SYM(internal_nonce_field_bytes)(nonce_mode);
    uint8_t nonce[CSM_CORE_NONCE_BYTES];
    uint8_t ekey[CSM_CORE_AEAD_KEY_BYTES];
    unsigned long long mac_len = 0ULL;
    if (peer_xpk == NULL || self_xsk == NULL || aad == NULL || out_nonce_cipher == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (plaintext_len > 0U && plaintext == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    ret = NAION_CSM_SYM(internal_derive)(peer_xpk, self_xsk, aad, ekey, nonce);
    if (ret != NAION_CSM_CONST(OK)) {
        return ret;
    }
    if (nonce_field != 0U) {
        /* Random mode: replace the derived nonce and store it in the packet. */
        ret = NAION_CSM_SYM(internal_randombytes)(nonce, sizeof(nonce));
        if (ret != NAION_CSM_CONST(OK)) {
            naion_memzero(nonce, sizeof(nonce));
            naion_memzero(ekey, sizeof(ekey));
            return ret;
        }
        memmove(out_nonce_cipher, nonce, sizeof(nonce));
    }
    ret = naion_aead_xchacha20poly1305_ietf_encrypt_detached(
        out_nonce_cipher + nonce_field + CSM_CORE_MAC_BYTES,
        out_nonce_cipher + nonce_field,
        &mac_len,
        plaintext,
        (unsigned long long) plaintext_len,
        aad,
        (unsigned long long) CSM_CORE_X_PK_BYTES,
        NULL,
        nonce,
        ekey
    );
    if (ret != 0 || mac_len != (unsigned long long) CSM_CORE_MAC_BYTES) {
        naion_memzero(nonce, sizeof(nonce));
        naion_memzero(ekey, sizeof(ekey));
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    naion_memzero(nonce, sizeof(nonce));
    naion_memzero(ekey, sizeof(ekey));
    return NAION_CSM_CONST(OK);
}

static int NAION_CSM_SYM(internal_open)(
    const uint8_t *nonce_cipher,
    size_t nonce_cipher_len,
    const uint8_t peer_xpk[CSM_CORE_X_PK_BYTES],
    const uint8_t self_xsk[CSM_CORE_X_SK_BYTES],
    const uint8_t aad[CSM_CORE_X_PK_BYTES],
    uint8_t *out_plaintext,
    size_t *out_plaintext_len,
    int nonce_mode
) {
    size_t nonce_field = NAION_CSM_SYM(internal_nonce_field_bytes)(nonce_mode);
    size_t plaintext_len;
    int ret;
    const uint8_t *nonce;
    const uint8_t *mac;
    const uint8_t *ciphertext;
    uint8_t derived_nonce[CSM_CORE_NONCE_BYTES];
    uint8_t ekey[CSM_CORE_AEAD_KEY_BYTES];
    if (nonce_cipher == NULL || peer_xpk == NULL || self_xsk == NULL || aad == NULL ||
        out_plaintext == NULL || out_plaintext_len == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (nonce_cipher_len <= nonce_field + (size_t) CSM_CORE_MAC_BYTES) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    plaintext_len = nonce_cipher_len - nonce_field - (size_t) CSM_CORE_MAC_BYTES;
    ret = NAION_CSM_SYM(internal_derive)(peer_xpk, self_xsk, aad, ekey, derived_nonce);
    if (ret != NAION_CSM_CONST(OK)) {
        return ret;
    }
    /* Random mode: the nonce travels in the packet. Derived mode: use the KDF output. */
    nonce = (nonce_field != 0U) ? nonce_cipher : derived_nonce;
    mac = nonce_cipher + nonce_field;
    ciphertext = nonce_cipher + nonce_field + CSM_CORE_MAC_BYTES;
    ret = naion_aead_xchacha20poly1305_ietf_decrypt_detached(
        out_plaintext,
        NULL,
        ciphertext,
        (unsigned long long) plaintext_len,
        mac,
        aad,
        (unsigned long long) CSM_CORE_X_PK_BYTES,
        nonce,
        ekey
    );
    naion_memzero(derived_nonce, sizeof(derived_nonce));
    naion_memzero(ekey, sizeof(ekey));
    if (ret != 0) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    *out_plaintext_len = plaintext_len;
    return NAION_CSM_CONST(OK);
}

static int NAION_CSM_SYM(internal_sign)(
    const uint8_t *buffer,
    size_t buffer_len,
    const uint8_t ed_secret_key[CSM_CORE_ED_SK_BYTES],
    uint8_t out_signature[CSM_CORE_SIGN_BYTES]
) {
    if (buffer == NULL || ed_secret_key == NULL || out_signature == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    return (NAION_CSM_PROV(sign_detached)(out_signature, buffer, buffer_len,
                                          ed_secret_key) == 0)
               ? NAION_CSM_CONST(OK)
               : NAION_CSM_CONST(ERR_CRYPTO);
}

static int NAION_CSM_SYM(internal_verify)(
    const uint8_t signature[CSM_CORE_SIGN_BYTES],
    const uint8_t *buffer,
    size_t buffer_len,
    const uint8_t ed_public_key[CSM_CORE_ED_PK_BYTES]
) {
    if (signature == NULL || buffer == NULL || ed_public_key == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    return (NAION_CSM_PROV(verify_detached)(signature, buffer, buffer_len,
                                            ed_public_key) == 0)
               ? NAION_CSM_CONST(OK)
               : NAION_CSM_CONST(ERR_VERIFY_FAILED);
}

int NAION_CSM_SYM(init)(void) {
    return (naion_init() == 0) ? NAION_CSM_CONST(OK) : NAION_CSM_CONST(ERR_CRYPTO);
}

/* ---- pk -> x cache (plan06 D5) -------------------------------------- */

/* Read-only use of the cache.  Encrypt takes const structs, so it never
 * writes the cache; on a mismatch or an invalid entry it recomputes via
 * the provider exactly where the old code called pk_to_x. */
static int NAION_CSM_SYM(cached_pk_to_x)(
    uint8_t *xpk,
    const NAION_CSM_SYM(x_cache) *cache,
    const uint8_t ed_pk[CSM_CORE_ED_PK_BYTES]) {
    if (cache->valid &&
        memcmp(cache->source, ed_pk, CSM_CORE_ED_PK_BYTES) == 0) {
        memmove(xpk, cache->x, CSM_CORE_X_PK_BYTES);
        return 0;
    }
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    /* A separate static key cannot be recomputed from the identity key; an
     * invalid cache means the peer key was never learnt. */
    return 1;
#else
    return NAION_CSM_PROV(pk_to_x)(xpk, ed_pk);
#endif
}

/* Refresh the cache where a peer public key is written (create / learn).
 * A failed conversion just leaves the cache invalid. */
#if !NAION_CSM_PROV_STATIC_X_SEPARATE
static void NAION_CSM_SYM(fill_pk_to_x_cache)(
    NAION_CSM_SYM(x_cache) *cache,
    const uint8_t ed_pk[CSM_CORE_ED_PK_BYTES]) {
    cache->valid = 0;
    if (NAION_CSM_PROV(pk_to_x)(cache->x, ed_pk) == 0) {
        memmove(cache->source, ed_pk, CSM_CORE_ED_PK_BYTES);
        cache->valid = 1;
    }
}
#else
/* Same, for a transported static public key: the cache stores the bytes as
 * they arrived (no conversion exists), so it only fails on NULL pointers,
 * which the callers have already rejected. */
static void NAION_CSM_SYM(fill_pk_to_x_cache)(
    NAION_CSM_SYM(x_cache) *cache,
    const uint8_t ed_pk[CSM_CORE_ED_PK_BYTES],
    const uint8_t xpk[CSM_CORE_X_PK_BYTES]) {
    memmove(cache->x, xpk, CSM_CORE_X_PK_BYTES);
    memmove(cache->source, ed_pk, CSM_CORE_ED_PK_BYTES);
    cache->valid = 1;
}
#endif

void NAION_CSM_SYM(client_wipe)(NAION_CSM_SYM(client) *client) {
    if (client != NULL) {
        naion_memzero(client, sizeof(*client));
    }
}

void NAION_CSM_SYM(server_wipe)(NAION_CSM_SYM(server) *server) {
    if (server != NULL) {
        naion_memzero(server, sizeof(*server));
    }
}

int NAION_CSM_SYM(client_create)(
    NAION_CSM_SYM(client) *client,
    const uint8_t ed_seed_client[CSM_CORE_SEED_BYTES],
    const uint8_t ed_public_key_server[CSM_CORE_ED_PK_BYTES]
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    ,
    const uint8_t x_public_key_server[CSM_CORE_X_PK_BYTES]
#endif
) {
    int ret;
    if (client == NULL || ed_seed_client == NULL || ed_public_key_server == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    if (x_public_key_server == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
#endif
    memset(client, 0, sizeof(*client));
    memmove(client->ed_seed, ed_seed_client, CSM_CORE_SEED_BYTES);
    memmove(client->server_ed_public_key, ed_public_key_server, CSM_CORE_ED_PK_BYTES);
    ret = NAION_CSM_PROV(seed_keypair)(
        client->ed_public_key,
        client->ed_secret_key,
        client->ed_seed
    );
    if (ret != 0) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    /* Own static key-exchange pair derived from the same seed. */
    if (NAION_CSM_PROV(static_x_keypair)(client->static_xpk, client->static_xsk,
                                         client->ed_seed) != 0) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    NAION_CSM_SYM(fill_pk_to_x_cache)(&client->server_x_cache,
                                      client->server_ed_public_key,
                                      x_public_key_server);
#else
    NAION_CSM_SYM(fill_pk_to_x_cache)(&client->server_x_cache,
                                      client->server_ed_public_key);
#endif
    return NAION_CSM_CONST(OK);
}

int NAION_CSM_SYM(server_create)(
    NAION_CSM_SYM(server) *server,
    const uint8_t ed_seed_server[CSM_CORE_SEED_BYTES]
) {
    int ret;
    if (server == NULL || ed_seed_server == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    memset(server, 0, sizeof(*server));
    memmove(server->ed_seed, ed_seed_server, CSM_CORE_SEED_BYTES);
    ret = NAION_CSM_PROV(seed_keypair)(
        server->ed_public_key,
        server->ed_secret_key,
        server->ed_seed
    );
    if (ret != 0) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    /* Own static key-exchange pair derived from the same seed. */
    if (NAION_CSM_PROV(static_x_keypair)(server->static_xpk, server->static_xsk,
                                         server->ed_seed) != 0) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
#endif
    server->client_public_key_initialized = 0;
    return NAION_CSM_CONST(OK);
}

size_t NAION_CSM_SYM(client_encrypt_size_ex)(size_t plaintext_len, int nonce_mode) {
    return (size_t) NAION_CSM_CONST(PACKET_OVERHEAD_EX)(nonce_mode) +
           (size_t) CSM_CORE_CLIENT_ID_BYTES +
           plaintext_len;
}

size_t NAION_CSM_SYM(client_encrypt_size)(size_t plaintext_len) {
    return NAION_CSM_SYM(client_encrypt_size_ex)(plaintext_len, NAION_CSM_CONST(NONCE_DERIVED));
}

size_t NAION_CSM_SYM(client_decrypt_max_plaintext_size_ex)(size_t packet_len, int nonce_mode) {
    const size_t fixed = (size_t) NAION_CSM_CONST(PACKET_OVERHEAD_EX)(nonce_mode);
    if (packet_len <= fixed) {
        return 0U;
    }
    return packet_len - fixed;
}

size_t NAION_CSM_SYM(client_decrypt_max_plaintext_size)(size_t packet_len) {
    return NAION_CSM_SYM(client_decrypt_max_plaintext_size_ex)(packet_len, NAION_CSM_CONST(NONCE_DERIVED));
}

size_t NAION_CSM_SYM(server_encrypt_size_ex)(size_t plaintext_len, int nonce_mode) {
    return (size_t) NAION_CSM_CONST(PACKET_OVERHEAD_EX)(nonce_mode) + plaintext_len;
}

size_t NAION_CSM_SYM(server_encrypt_size)(size_t plaintext_len) {
    return NAION_CSM_SYM(server_encrypt_size_ex)(plaintext_len, NAION_CSM_CONST(NONCE_DERIVED));
}

size_t NAION_CSM_SYM(server_decrypt_max_plaintext_size_ex)(size_t packet_len, int nonce_mode) {
    const size_t fixed = (size_t) NAION_CSM_CONST(PACKET_OVERHEAD_EX)(nonce_mode) +
                         (size_t) CSM_CORE_CLIENT_ID_BYTES;
    if (packet_len <= fixed) {
        return 0U;
    }
    return packet_len - fixed;
}

size_t NAION_CSM_SYM(server_decrypt_max_plaintext_size)(size_t packet_len) {
    return NAION_CSM_SYM(server_decrypt_max_plaintext_size_ex)(packet_len, NAION_CSM_CONST(NONCE_DERIVED));
}

int NAION_CSM_SYM(client_encrypt_ex)(
    const NAION_CSM_SYM(client) *client,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len,
    int nonce_mode
) {
    uint8_t server_xpk[CSM_CORE_X_PK_BYTES];
    uint8_t session_xsk[CSM_CORE_X_SK_BYTES];
    uint8_t session_xpk[CSM_CORE_X_PK_BYTES];
    uint8_t *sig;
    uint8_t *body;
    uint8_t *body_payload;
    size_t body_payload_len;
    size_t plain_payload_len = 0U;
    uint8_t *plain_payload = NULL;
    int ret = NAION_CSM_CONST(ERR_CRYPTO);

    if (out_packet_len != NULL) {
        *out_packet_len = 0U;
    }
    if (client == NULL || out_packet == NULL || out_packet_len == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (plaintext == NULL && plaintext_len > 0U) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (plaintext_len == 0U) {
        return NAION_CSM_CONST(ERR_NO_DATA);
    }
    if (out_packet_cap < NAION_CSM_SYM(client_encrypt_size_ex)(plaintext_len, nonce_mode)) {
        return NAION_CSM_CONST(ERR_BUFFER_TOO_SMALL);
    }

    if (NAION_CSM_SYM(cached_pk_to_x)(server_xpk, &client->server_x_cache,
                                      client->server_ed_public_key) != 0) {
        goto __ERROR__;
    }
    if (NAION_CSM_PROV(x_keypair)(session_xpk, session_xsk) != 0) {
        goto __ERROR__;
    }

    sig = out_packet;
    body = out_packet + CSM_CORE_SIGN_BYTES;
    memmove(body, session_xpk, CSM_CORE_X_PK_BYTES);
    body_payload = body + CSM_CORE_X_PK_BYTES;
    body_payload_len = NAION_CSM_SYM(internal_nonce_field_bytes)(nonce_mode) + (size_t) CSM_CORE_MAC_BYTES + (size_t) CSM_CORE_CLIENT_ID_BYTES + plaintext_len;
    plain_payload_len = (size_t) CSM_CORE_CLIENT_ID_BYTES + plaintext_len;
    plain_payload = (uint8_t *) malloc(plain_payload_len);
    if (plain_payload == NULL) {
        goto __ERROR__;
    }
    memmove(plain_payload, client->ed_public_key, CSM_CORE_ED_PK_BYTES);
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    /* The static public key travels right behind the identity public key. */
    memmove(plain_payload + CSM_CORE_ED_PK_BYTES, client->static_xpk,
            CSM_CORE_X_PK_BYTES);
#endif
    memmove(plain_payload + CSM_CORE_CLIENT_ID_BYTES, plaintext, plaintext_len);
    if (NAION_CSM_SYM(internal_seal)(
            plain_payload,
            plain_payload_len,
            server_xpk,
            session_xsk,
            session_xpk,
            body_payload,
            nonce_mode) != NAION_CSM_CONST(OK)) {
        goto __ERROR__;
    }
    if (NAION_CSM_SYM(internal_sign)(body, (size_t) CSM_CORE_X_PK_BYTES + body_payload_len,
                                     client->ed_secret_key, sig) != NAION_CSM_CONST(OK)) {
        goto __ERROR__;
    }
    *out_packet_len = NAION_CSM_SYM(client_encrypt_size_ex)(plaintext_len, nonce_mode);
    ret = NAION_CSM_CONST(OK);
    /* Fall through into the zeroing of the temporary secrets: the success
     * path must not leave them behind either (plan05 appendix C, problem 2).
     * The SESSION handshakes do NOT do this: their __ERROR__ blocks zero
     * struct members that a successful handshake still needs. */


__ERROR__:
    if (plain_payload != NULL) {
        naion_memzero(plain_payload, plain_payload_len);
    }
    naion_memzero(server_xpk, sizeof(server_xpk));
    naion_memzero(session_xsk, sizeof(session_xsk));
    naion_memzero(session_xpk, sizeof(session_xpk));
    if (plain_payload != NULL) {
        free(plain_payload);
    }
    return ret;
}

int NAION_CSM_SYM(client_decrypt_ex)(
    const NAION_CSM_SYM(client) *client,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len,
    int nonce_mode
) {
    const size_t nonce_field = NAION_CSM_SYM(internal_nonce_field_bytes)(nonce_mode);
    size_t min_size = (size_t) CSM_CORE_SIGN_BYTES +
                      (size_t) CSM_CORE_X_PK_BYTES +
                      nonce_field +
                      (size_t) CSM_CORE_MAC_BYTES;
    const uint8_t *sig;
    const uint8_t *body;
    const uint8_t *session_xpk;
    const uint8_t *nonce_cipher;
    size_t nonce_cipher_len;
    uint8_t client_xsk[CSM_CORE_X_SK_BYTES];
    uint8_t *opened_buf = NULL;
    size_t opened_cap = 0U;
    size_t plaintext_len = 0U;
    int ret = NAION_CSM_CONST(ERR_CRYPTO);

    if (out_plaintext_len != NULL) {
        *out_plaintext_len = 0U;
    }
    if (client == NULL || packet == NULL || out_plaintext == NULL || out_plaintext_len == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (packet_len <= min_size) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (out_plaintext_cap < NAION_CSM_SYM(client_decrypt_max_plaintext_size_ex)(packet_len, nonce_mode)) {
        return NAION_CSM_CONST(ERR_BUFFER_TOO_SMALL);
    }
    sig = packet;
    body = packet + CSM_CORE_SIGN_BYTES;
    if (NAION_CSM_SYM(internal_verify)(sig, body, packet_len - (size_t) CSM_CORE_SIGN_BYTES,
                                       client->server_ed_public_key) != NAION_CSM_CONST(OK)) {
        return NAION_CSM_CONST(ERR_VERIFY_FAILED);
    }
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    /* The static secret key is stored in the struct; no conversion exists. */
    memmove(client_xsk, client->static_xsk, CSM_CORE_X_SK_BYTES);
#else
    if (NAION_CSM_PROV(sk_to_x)(client_xsk, client->ed_secret_key) != 0) {
        goto __ERROR__;
    }
#endif
    session_xpk = body;
    nonce_cipher = body + CSM_CORE_X_PK_BYTES;
    nonce_cipher_len = packet_len - (size_t) CSM_CORE_SIGN_BYTES - (size_t) CSM_CORE_X_PK_BYTES;
    opened_cap = packet_len -
                 (size_t) CSM_CORE_SIGN_BYTES -
                 (size_t) CSM_CORE_X_PK_BYTES -
                 nonce_field -
                 (size_t) CSM_CORE_MAC_BYTES;
    opened_buf = (uint8_t *) malloc(opened_cap);
    if (opened_buf == NULL) {
        goto __ERROR__;
    }
    if (NAION_CSM_SYM(internal_open)(
            nonce_cipher,
            nonce_cipher_len,
            session_xpk,
            client_xsk,
            session_xpk,
            opened_buf,
            &plaintext_len,
            nonce_mode) != NAION_CSM_CONST(OK)) {
        goto __ERROR__;
    }
    memmove(out_plaintext, opened_buf, plaintext_len);
    *out_plaintext_len = plaintext_len;
    ret = NAION_CSM_CONST(OK);
    /* Fall through into the zeroing of the temporary secrets: the success
     * path must not leave them behind either (plan05 appendix C, problem 2).
     * The SESSION handshakes do NOT do this: their __ERROR__ blocks zero
     * struct members that a successful handshake still needs. */


__ERROR__:
    if (opened_buf != NULL) {
        naion_memzero(opened_buf, opened_cap);
    }
    naion_memzero(client_xsk, sizeof(client_xsk));
    if (opened_buf != NULL) {
        free(opened_buf);
    }
    return ret;
}

int NAION_CSM_SYM(server_decrypt_ex)(
    NAION_CSM_SYM(server) *server,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len,
    int nonce_mode
) {
    const size_t nonce_field = NAION_CSM_SYM(internal_nonce_field_bytes)(nonce_mode);
    size_t min_size = (size_t) CSM_CORE_SIGN_BYTES +
                      (size_t) CSM_CORE_X_PK_BYTES +
                      nonce_field +
                      (size_t) CSM_CORE_MAC_BYTES +
                      (size_t) CSM_CORE_CLIENT_ID_BYTES;
    const uint8_t *sig;
    const uint8_t *body;
    const uint8_t *session_xpk;
    const uint8_t *nonce_cipher;
    size_t nonce_cipher_len;
    uint8_t server_xsk[CSM_CORE_X_SK_BYTES];
    uint8_t client_ed_public_key[CSM_CORE_ED_PK_BYTES];
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    uint8_t client_static_xpk[CSM_CORE_X_PK_BYTES];
#endif
    uint8_t *opened_buf = NULL;
    size_t opened_cap = 0U;
    size_t opened_len = 0U;
    int ret = NAION_CSM_CONST(ERR_CRYPTO);

    if (out_plaintext_len != NULL) {
        *out_plaintext_len = 0U;
    }
    if (server == NULL || packet == NULL || out_plaintext == NULL || out_plaintext_len == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (packet_len <= min_size) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (out_plaintext_cap < NAION_CSM_SYM(server_decrypt_max_plaintext_size_ex)(packet_len, nonce_mode)) {
        return NAION_CSM_CONST(ERR_BUFFER_TOO_SMALL);
    }
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    /* The static secret key is stored in the struct; no conversion exists. */
    memmove(server_xsk, server->static_xsk, CSM_CORE_X_SK_BYTES);
#else
    if (NAION_CSM_PROV(sk_to_x)(server_xsk, server->ed_secret_key) != 0) {
        goto __ERROR__;
    }
#endif
    sig = packet;
    body = packet + CSM_CORE_SIGN_BYTES;
    session_xpk = body;
    nonce_cipher = body + CSM_CORE_X_PK_BYTES;
    nonce_cipher_len = packet_len - (size_t) CSM_CORE_SIGN_BYTES - (size_t) CSM_CORE_X_PK_BYTES;
    opened_cap = nonce_cipher_len - nonce_field - (size_t) CSM_CORE_MAC_BYTES;
    opened_buf = (uint8_t *) malloc(opened_cap);
    if (opened_buf == NULL) {
        goto __ERROR__;
    }

    if (NAION_CSM_SYM(internal_open)(
            nonce_cipher,
            nonce_cipher_len,
            session_xpk,
            server_xsk,
            session_xpk,
            opened_buf,
            &opened_len,
            nonce_mode) != NAION_CSM_CONST(OK)) {
        goto __ERROR__;
    }
    if (opened_len <= (size_t) CSM_CORE_CLIENT_ID_BYTES) {
        goto __ERROR__;
    }

    memmove(client_ed_public_key, opened_buf, CSM_CORE_ED_PK_BYTES);
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    memmove(client_static_xpk, opened_buf + CSM_CORE_ED_PK_BYTES,
            CSM_CORE_X_PK_BYTES);
#endif
    if (NAION_CSM_SYM(internal_verify)(sig, body, packet_len - (size_t) CSM_CORE_SIGN_BYTES,
                                       client_ed_public_key) != NAION_CSM_CONST(OK)) {
        goto __ERROR__;
    }
    memmove(server->client_ed_public_key, client_ed_public_key, CSM_CORE_ED_PK_BYTES);
    server->client_public_key_initialized = 1;
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    NAION_CSM_SYM(fill_pk_to_x_cache)(&server->client_x_cache,
                                      server->client_ed_public_key,
                                      client_static_xpk);
#else
    NAION_CSM_SYM(fill_pk_to_x_cache)(&server->client_x_cache,
                                      server->client_ed_public_key);
#endif
    memmove(
        out_plaintext,
        opened_buf + CSM_CORE_CLIENT_ID_BYTES,
        opened_len - (size_t) CSM_CORE_CLIENT_ID_BYTES
    );
    *out_plaintext_len = opened_len - (size_t) CSM_CORE_CLIENT_ID_BYTES;
    ret = NAION_CSM_CONST(OK);
    /* Fall through into the zeroing of the temporary secrets: the success
     * path must not leave them behind either (plan05 appendix C, problem 2).
     * The SESSION handshakes do NOT do this: their __ERROR__ blocks zero
     * struct members that a successful handshake still needs. */


__ERROR__:
    if (opened_buf != NULL) {
        naion_memzero(opened_buf, opened_cap);
    }
    naion_memzero(client_ed_public_key, sizeof(client_ed_public_key));
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    naion_memzero(client_static_xpk, sizeof(client_static_xpk));
#endif
    naion_memzero(server_xsk, sizeof(server_xsk));
    if (opened_buf != NULL) {
        free(opened_buf);
    }
    return ret;
}

int NAION_CSM_SYM(server_encrypt_ex)(
    const NAION_CSM_SYM(server) *server,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len,
    int nonce_mode
) {
    uint8_t client_xpk[CSM_CORE_X_PK_BYTES];
    uint8_t session_xsk[CSM_CORE_X_SK_BYTES];
    uint8_t session_xpk[CSM_CORE_X_PK_BYTES];
    uint8_t *sig;
    uint8_t *body;
    uint8_t *body_payload;
    size_t body_payload_len;
    int ret = NAION_CSM_CONST(ERR_CRYPTO);

    if (out_packet_len != NULL) {
        *out_packet_len = 0U;
    }
    if (server == NULL || out_packet == NULL || out_packet_len == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (plaintext == NULL && plaintext_len > 0U) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (plaintext_len == 0U) {
        return NAION_CSM_CONST(ERR_NO_DATA);
    }
    if (!server->client_public_key_initialized) {
        return NAION_CSM_CONST(ERR_STATE);
    }
    if (out_packet_cap < NAION_CSM_SYM(server_encrypt_size_ex)(plaintext_len, nonce_mode)) {
        return NAION_CSM_CONST(ERR_BUFFER_TOO_SMALL);
    }
    if (NAION_CSM_SYM(cached_pk_to_x)(client_xpk, &server->client_x_cache,
                                      server->client_ed_public_key) != 0) {
        goto __ERROR__;
    }
    if (NAION_CSM_PROV(x_keypair)(session_xpk, session_xsk) != 0) {
        goto __ERROR__;
    }

    sig = out_packet;
    body = out_packet + CSM_CORE_SIGN_BYTES;
    memmove(body, session_xpk, CSM_CORE_X_PK_BYTES);
    body_payload = body + CSM_CORE_X_PK_BYTES;
    body_payload_len = NAION_CSM_SYM(internal_nonce_field_bytes)(nonce_mode) + (size_t) CSM_CORE_MAC_BYTES + plaintext_len;
    if (NAION_CSM_SYM(internal_seal)(
            plaintext,
            plaintext_len,
            client_xpk,
            session_xsk,
            session_xpk,
            body_payload,
            nonce_mode) != NAION_CSM_CONST(OK)) {
        goto __ERROR__;
    }
    if (NAION_CSM_SYM(internal_sign)(body, (size_t) CSM_CORE_X_PK_BYTES + body_payload_len,
                                     server->ed_secret_key, sig) != NAION_CSM_CONST(OK)) {
        goto __ERROR__;
    }
    *out_packet_len = NAION_CSM_SYM(server_encrypt_size_ex)(plaintext_len, nonce_mode);
    ret = NAION_CSM_CONST(OK);
    /* Fall through into the zeroing of the temporary secrets: the success
     * path must not leave them behind either (plan05 appendix C, problem 2).
     * The SESSION handshakes do NOT do this: their __ERROR__ blocks zero
     * struct members that a successful handshake still needs. */


__ERROR__:
    naion_memzero(client_xpk, sizeof(client_xpk));
    naion_memzero(session_xsk, sizeof(session_xsk));
    naion_memzero(session_xpk, sizeof(session_xpk));
    return ret;
}

/* Defaults: derived nonce, compact packet (no nonce field). */
int NAION_CSM_SYM(client_encrypt)(
    const NAION_CSM_SYM(client) *client,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len
) {
    return NAION_CSM_SYM(client_encrypt_ex)(client, plaintext, plaintext_len, out_packet,
                                            out_packet_cap, out_packet_len,
                                            NAION_CSM_CONST(NONCE_DERIVED));
}

int NAION_CSM_SYM(client_decrypt)(
    const NAION_CSM_SYM(client) *client,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len
) {
    return NAION_CSM_SYM(client_decrypt_ex)(client, packet, packet_len, out_plaintext,
                                            out_plaintext_cap, out_plaintext_len,
                                            NAION_CSM_CONST(NONCE_DERIVED));
}

int NAION_CSM_SYM(server_decrypt)(
    NAION_CSM_SYM(server) *server,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t *out_plaintext,
    size_t out_plaintext_cap,
    size_t *out_plaintext_len
) {
    return NAION_CSM_SYM(server_decrypt_ex)(server, packet, packet_len, out_plaintext,
                                            out_plaintext_cap, out_plaintext_len,
                                            NAION_CSM_CONST(NONCE_DERIVED));
}

int NAION_CSM_SYM(server_encrypt)(
    const NAION_CSM_SYM(server) *server,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *out_packet,
    size_t out_packet_cap,
    size_t *out_packet_len
) {
    return NAION_CSM_SYM(server_encrypt_ex)(server, plaintext, plaintext_len, out_packet,
                                            out_packet_cap, out_packet_len,
                                            NAION_CSM_CONST(NONCE_DERIVED));
}

#endif /* NAION_CSM_LEVEL >= 3 */

#if NAION_CSM_LEVEL >= 4

int NAION_CSM_SYM(ca_client_create)(NAION_CSM_SYM(ca_client) *client,
                                    const uint8_t ed_seed[CSM_CORE_SEED_BYTES],
                                    const uint8_t ca_ed_pk[CSM_CORE_ED_PK_BYTES]) {
    int ret;
    if (client == NULL || ed_seed == NULL || ca_ed_pk == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    memset(client, 0, sizeof(*client));
    memmove(client->ed_seed, ed_seed, CSM_CORE_SEED_BYTES);
    memmove(client->ca_ed_public_key, ca_ed_pk, CSM_CORE_ED_PK_BYTES);
    ret = NAION_CSM_PROV(seed_keypair)(
        client->ed_public_key, client->ed_secret_key, client->ed_seed);
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    /* Own static key-exchange pair derived from the same seed. */
    if (ret == 0 &&
        NAION_CSM_PROV(static_x_keypair)(client->static_xpk, client->static_xsk,
                                         client->ed_seed) != 0) {
        ret = 1;
    }
#endif
    client->server_key_verified = 0;
    return (ret == 0) ? NAION_CSM_CONST(OK) : NAION_CSM_CONST(ERR_CRYPTO);
}

int NAION_CSM_SYM(ca_server_create)(NAION_CSM_SYM(ca_server) *server,
                                    const uint8_t ed_seed[CSM_CORE_SEED_BYTES],
                                    const uint8_t ca_signature[CSM_CORE_SIGN_BYTES]) {
    int ret;
    if (server == NULL || ed_seed == NULL || ca_signature == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    memset(server, 0, sizeof(*server));
    memmove(server->ed_seed, ed_seed, CSM_CORE_SEED_BYTES);
    memmove(server->ca_signature, ca_signature, CSM_CORE_SIGN_BYTES);
    ret = NAION_CSM_PROV(seed_keypair)(
        server->ed_public_key, server->ed_secret_key, server->ed_seed);
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    /* Own static key-exchange pair derived from the same seed. */
    if (ret == 0 &&
        NAION_CSM_PROV(static_x_keypair)(server->static_xpk, server->static_xsk,
                                         server->ed_seed) != 0) {
        ret = 1;
    }
#endif
    server->client_key_verified = 0;
    return (ret == 0) ? NAION_CSM_CONST(OK) : NAION_CSM_CONST(ERR_CRYPTO);
}

size_t NAION_CSM_SYM(ca_handshake_response_size)(void) {
    return NAION_CSM_CONST(CA_CERT_BYTES);
}

int NAION_CSM_SYM(ca_handshake_response)(const NAION_CSM_SYM(ca_server) *server,
                                         uint8_t out_m1[NAION_CSM_CONST(CA_CERT_BYTES)],
                                         size_t out_cap, size_t *out_len) {
    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (server == NULL || out_m1 == NULL || out_len == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (out_cap < NAION_CSM_CONST(CA_CERT_BYTES)) {
        return NAION_CSM_CONST(ERR_BUFFER_TOO_SMALL);
    }
    memmove(out_m1, server->ed_public_key, CSM_CORE_ED_PK_BYTES);
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    /* The certificate carries the static key-exchange public key behind the
     * identity public key; the CA signed both. */
    memmove(out_m1 + CSM_CORE_ED_PK_BYTES, server->static_xpk,
            CSM_CORE_X_PK_BYTES);
    memmove(out_m1 + CSM_CORE_CLIENT_ID_BYTES,
            server->ca_signature, CSM_CORE_SIGN_BYTES);
#else
    memmove(out_m1 + CSM_CORE_ED_PK_BYTES,
            server->ca_signature, CSM_CORE_SIGN_BYTES);
#endif
    *out_len = NAION_CSM_CONST(CA_CERT_BYTES);
    return NAION_CSM_CONST(OK);
}

int NAION_CSM_SYM(ca_handshake_verify)(NAION_CSM_SYM(ca_client) *client,
                                       const uint8_t *m1, size_t m1_len) {
    if (client == NULL || m1 == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (m1_len != NAION_CSM_CONST(CA_CERT_BYTES)) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (NAION_CSM_SYM(internal_verify)(
            m1 + CSM_CORE_CLIENT_ID_BYTES,
            m1,
            CSM_CORE_CLIENT_ID_BYTES,
            client->ca_ed_public_key) != NAION_CSM_CONST(OK)) {
        return NAION_CSM_CONST(ERR_VERIFY_FAILED);
    }
    memmove(client->server_ed_public_key, m1, CSM_CORE_ED_PK_BYTES);
    client->server_key_verified = 1;
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    NAION_CSM_SYM(fill_pk_to_x_cache)(&client->server_x_cache,
                                      client->server_ed_public_key,
                                      m1 + CSM_CORE_ED_PK_BYTES);
#else
    NAION_CSM_SYM(fill_pk_to_x_cache)(&client->server_x_cache,
                                      client->server_ed_public_key);
#endif
    return NAION_CSM_CONST(OK);
}

size_t NAION_CSM_SYM(ca_client_encrypt_size_ex)(size_t plaintext_len, int nonce_mode) {
    return NAION_CSM_SYM(client_encrypt_size_ex)(plaintext_len, nonce_mode);
}

size_t NAION_CSM_SYM(ca_client_encrypt_size)(size_t plaintext_len) {
    return NAION_CSM_SYM(client_encrypt_size_ex)(plaintext_len, NAION_CSM_CONST(NONCE_DERIVED));
}

size_t NAION_CSM_SYM(ca_client_decrypt_max_plaintext_size_ex)(size_t packet_len, int nonce_mode) {
    return NAION_CSM_SYM(client_decrypt_max_plaintext_size_ex)(packet_len, nonce_mode);
}

size_t NAION_CSM_SYM(ca_client_decrypt_max_plaintext_size)(size_t packet_len) {
    return NAION_CSM_SYM(client_decrypt_max_plaintext_size_ex)(packet_len, NAION_CSM_CONST(NONCE_DERIVED));
}

size_t NAION_CSM_SYM(ca_server_encrypt_size_ex)(size_t plaintext_len, int nonce_mode) {
    return NAION_CSM_SYM(server_encrypt_size_ex)(plaintext_len, nonce_mode);
}

size_t NAION_CSM_SYM(ca_server_encrypt_size)(size_t plaintext_len) {
    return NAION_CSM_SYM(server_encrypt_size_ex)(plaintext_len, NAION_CSM_CONST(NONCE_DERIVED));
}

size_t NAION_CSM_SYM(ca_server_decrypt_max_plaintext_size_ex)(size_t packet_len, int nonce_mode) {
    return NAION_CSM_SYM(server_decrypt_max_plaintext_size_ex)(packet_len, nonce_mode);
}

size_t NAION_CSM_SYM(ca_server_decrypt_max_plaintext_size)(size_t packet_len) {
    return NAION_CSM_SYM(server_decrypt_max_plaintext_size_ex)(packet_len, NAION_CSM_CONST(NONCE_DERIVED));
}

int NAION_CSM_SYM(ca_client_encrypt_ex)(NAION_CSM_SYM(ca_client) *client,
                                        const uint8_t *plaintext, size_t plaintext_len,
                                        uint8_t *out, size_t out_cap, size_t *out_len,
                                        int nonce_mode) {
    NAION_CSM_SYM(client) view;
    int ret;
    if (client == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (!client->server_key_verified) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return NAION_CSM_CONST(ERR_STATE);
    }
    /* Reuse the Layer 3 client encryptor over the same key layout. */
    memmove(view.ed_seed, client->ed_seed, CSM_CORE_SEED_BYTES);
    memmove(view.ed_secret_key, client->ed_secret_key, CSM_CORE_ED_SK_BYTES);
    memmove(view.ed_public_key, client->ed_public_key, CSM_CORE_ED_PK_BYTES);
    memmove(view.server_ed_public_key, client->server_ed_public_key, CSM_CORE_ED_PK_BYTES);
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    memmove(view.static_xpk, client->static_xpk, CSM_CORE_X_PK_BYTES);
    memmove(view.static_xsk, client->static_xsk, CSM_CORE_X_SK_BYTES);
#endif
    view.server_x_cache = client->server_x_cache;
    ret = NAION_CSM_SYM(client_encrypt_ex)(&view, plaintext, plaintext_len, out, out_cap, out_len,
                                           nonce_mode);
    naion_memzero(&view, sizeof(view));
    return ret;
}

int NAION_CSM_SYM(ca_client_encrypt)(NAION_CSM_SYM(ca_client) *client,
                                     const uint8_t *plaintext, size_t plaintext_len,
                                     uint8_t *out, size_t out_cap, size_t *out_len) {
    return NAION_CSM_SYM(ca_client_encrypt_ex)(client, plaintext, plaintext_len, out, out_cap,
                                                out_len, NAION_CSM_CONST(NONCE_DERIVED));
}

int NAION_CSM_SYM(ca_client_decrypt_ex)(const NAION_CSM_SYM(ca_client) *client,
                                        const uint8_t *packet, size_t packet_len,
                                        uint8_t *out, size_t out_cap, size_t *out_len,
                                        int nonce_mode) {
    NAION_CSM_SYM(client) view;
    int ret;
    if (client == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (!client->server_key_verified) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return NAION_CSM_CONST(ERR_STATE);
    }
    memmove(view.ed_seed, client->ed_seed, CSM_CORE_SEED_BYTES);
    memmove(view.ed_secret_key, client->ed_secret_key, CSM_CORE_ED_SK_BYTES);
    memmove(view.ed_public_key, client->ed_public_key, CSM_CORE_ED_PK_BYTES);
    memmove(view.server_ed_public_key, client->server_ed_public_key, CSM_CORE_ED_PK_BYTES);
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    memmove(view.static_xpk, client->static_xpk, CSM_CORE_X_PK_BYTES);
    memmove(view.static_xsk, client->static_xsk, CSM_CORE_X_SK_BYTES);
#endif
    view.server_x_cache = client->server_x_cache;
    ret = NAION_CSM_SYM(client_decrypt_ex)(&view, packet, packet_len, out, out_cap, out_len,
                                           nonce_mode);
    naion_memzero(&view, sizeof(view));
    return ret;
}

int NAION_CSM_SYM(ca_client_decrypt)(const NAION_CSM_SYM(ca_client) *client,
                                     const uint8_t *packet, size_t packet_len,
                                     uint8_t *out, size_t out_cap, size_t *out_len) {
    return NAION_CSM_SYM(ca_client_decrypt_ex)(client, packet, packet_len, out, out_cap, out_len,
                                                NAION_CSM_CONST(NONCE_DERIVED));
}

int NAION_CSM_SYM(ca_server_encrypt_ex)(const NAION_CSM_SYM(ca_server) *server,
                                        const uint8_t *plaintext, size_t plaintext_len,
                                        uint8_t *out, size_t out_cap, size_t *out_len,
                                        int nonce_mode) {
    NAION_CSM_SYM(server) view;
    int ret;
    if (server == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (!server->client_key_verified) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return NAION_CSM_CONST(ERR_STATE);
    }
    memmove(view.ed_seed, server->ed_seed, CSM_CORE_SEED_BYTES);
    memmove(view.ed_secret_key, server->ed_secret_key, CSM_CORE_ED_SK_BYTES);
    memmove(view.ed_public_key, server->ed_public_key, CSM_CORE_ED_PK_BYTES);
    memmove(view.client_ed_public_key, server->client_ed_public_key, CSM_CORE_ED_PK_BYTES);
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    memmove(view.static_xpk, server->static_xpk, CSM_CORE_X_PK_BYTES);
    memmove(view.static_xsk, server->static_xsk, CSM_CORE_X_SK_BYTES);
#endif
    view.client_public_key_initialized = server->client_key_verified;
    view.client_x_cache = server->client_x_cache;
    ret = NAION_CSM_SYM(server_encrypt_ex)(&view, plaintext, plaintext_len, out, out_cap, out_len,
                                           nonce_mode);
    naion_memzero(&view, sizeof(view));
    return ret;
}

int NAION_CSM_SYM(ca_server_encrypt)(const NAION_CSM_SYM(ca_server) *server,
                                     const uint8_t *plaintext, size_t plaintext_len,
                                     uint8_t *out, size_t out_cap, size_t *out_len) {
    return NAION_CSM_SYM(ca_server_encrypt_ex)(server, plaintext, plaintext_len, out, out_cap,
                                                out_len, NAION_CSM_CONST(NONCE_DERIVED));
}

int NAION_CSM_SYM(ca_server_decrypt_ex)(NAION_CSM_SYM(ca_server) *server,
                                        const uint8_t *packet, size_t packet_len,
                                        uint8_t *out, size_t out_cap, size_t *out_len,
                                        int nonce_mode) {
    NAION_CSM_SYM(server) view;
    int ret;
    if (server == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    memmove(view.ed_seed, server->ed_seed, CSM_CORE_SEED_BYTES);
    memmove(view.ed_secret_key, server->ed_secret_key, CSM_CORE_ED_SK_BYTES);
    memmove(view.ed_public_key, server->ed_public_key, CSM_CORE_ED_PK_BYTES);
    memmove(view.client_ed_public_key, server->client_ed_public_key, CSM_CORE_ED_PK_BYTES);
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    memmove(view.static_xpk, server->static_xpk, CSM_CORE_X_PK_BYTES);
    memmove(view.static_xsk, server->static_xsk, CSM_CORE_X_SK_BYTES);
#endif
    view.client_public_key_initialized = server->client_key_verified;
    view.client_x_cache = server->client_x_cache;
    ret = NAION_CSM_SYM(server_decrypt_ex)(&view, packet, packet_len, out, out_cap, out_len,
                                           nonce_mode);
    /* Reflect any client key learnt from the first packet back to the CA server. */
    memmove(server->client_ed_public_key, view.client_ed_public_key, CSM_CORE_ED_PK_BYTES);
    server->client_key_verified = view.client_public_key_initialized;
    server->client_x_cache = view.client_x_cache;
    naion_memzero(&view, sizeof(view));
    return ret;
}

int NAION_CSM_SYM(ca_server_decrypt)(NAION_CSM_SYM(ca_server) *server,
                                     const uint8_t *packet, size_t packet_len,
                                     uint8_t *out, size_t out_cap, size_t *out_len) {
    return NAION_CSM_SYM(ca_server_decrypt_ex)(server, packet, packet_len, out, out_cap, out_len,
                                                NAION_CSM_CONST(NONCE_DERIVED));
}

void NAION_CSM_SYM(ca_client_wipe)(NAION_CSM_SYM(ca_client) *client) {
    if (client != NULL) {
        naion_memzero(client, sizeof(*client));
    }
}

void NAION_CSM_SYM(ca_server_wipe)(NAION_CSM_SYM(ca_server) *server) {
    if (server != NULL) {
        naion_memzero(server, sizeof(*server));
    }
}

#endif /* NAION_CSM_LEVEL >= 4 */

#if NAION_CSM_LEVEL >= 5

/*
 * Packet layout (post-handshake):
 *   [0..]     detached signature over body (provider sign bytes)
 *   then      24-byte XChaCha20-Poly1305 nonce
 *   then      16-byte Poly1305 MAC
 *   then      ciphertext (same length as plaintext)
 *
 * Both sides hold the other's identity public key from the handshake, so decrypt
 * is verify-then-AEAD symmetrically (no decrypt-then-verify as in Layer 3/4).
 */

int NAION_CSM_SYM(sess_client_create)(
    NAION_CSM_SYM(sess_client) *client,
    const uint8_t ed_seed[CSM_CORE_SEED_BYTES],
    const uint8_t ca_ed_pk[CSM_CORE_ED_PK_BYTES]) {
    int ret;
    if (client == NULL || ed_seed == NULL || ca_ed_pk == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    memset(client, 0, sizeof(*client));
    memmove(client->ed_seed, ed_seed, CSM_CORE_SEED_BYTES);
    memmove(client->ca_ed_public_key, ca_ed_pk, CSM_CORE_ED_PK_BYTES);
    ret = NAION_CSM_PROV(seed_keypair)(
        client->ed_public_key, client->ed_secret_key, client->ed_seed);
    client->handshake_complete = 0;
    return (ret == 0) ? NAION_CSM_CONST(OK) : NAION_CSM_CONST(ERR_CRYPTO);
}

int NAION_CSM_SYM(sess_server_create)(
    NAION_CSM_SYM(sess_server) *server,
    const uint8_t ed_seed[CSM_CORE_SEED_BYTES],
    const uint8_t ca_signature[CSM_CORE_SIGN_BYTES]) {
    int ret;
    if (server == NULL || ed_seed == NULL || ca_signature == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    memset(server, 0, sizeof(*server));
    memmove(server->ed_seed, ed_seed, CSM_CORE_SEED_BYTES);
    memmove(server->ca_signature, ca_signature, CSM_CORE_SIGN_BYTES);
    ret = NAION_CSM_PROV(seed_keypair)(
        server->ed_public_key, server->ed_secret_key, server->ed_seed);
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    /* The certificate inside SERVER_RESPONSE carries the static public key,
     * so the server needs its static pair from the start. */
    if (ret == 0 &&
        NAION_CSM_PROV(static_x_keypair)(server->static_xpk, server->static_xsk,
                                         server->ed_seed) != 0) {
        ret = 1;
    }
#endif
    server->handshake_complete = 0;
    return (ret == 0) ? NAION_CSM_CONST(OK) : NAION_CSM_CONST(ERR_CRYPTO);
}

void NAION_CSM_SYM(sess_client_wipe)(NAION_CSM_SYM(sess_client) *client) {
    if (client != NULL) {
        naion_memzero(client, sizeof(*client));
    }
}

void NAION_CSM_SYM(sess_server_wipe)(NAION_CSM_SYM(sess_server) *server) {
    if (server != NULL) {
        naion_memzero(server, sizeof(*server));
    }
}

/*
 * Derive the session AEAD key from the ephemeral key-exchange shared secret.
 * peer_xpk feeds the key exchange; client_xpk and server_xpk (in that fixed
 * order) feed the provider session KDF so both roles compute the same key.
 */
static int
NAION_CSM_SYM(sess_derive_aead_key)(uint8_t aead_key[CSM_CORE_AEAD_KEY_BYTES],
                                    const uint8_t my_xsk[CSM_CORE_X_SK_BYTES],
                                    const uint8_t peer_xpk[CSM_CORE_X_PK_BYTES],
                                    const uint8_t client_xpk[CSM_CORE_X_PK_BYTES],
                                    const uint8_t server_xpk[CSM_CORE_X_PK_BYTES]) {
    uint8_t shared[CSM_CORE_X_PK_BYTES];
    int ret;
    if (NAION_CSM_PROV(x_shared)(shared, my_xsk, peer_xpk) != 0) {
        naion_memzero(aead_key, CSM_CORE_AEAD_KEY_BYTES);
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    ret = NAION_CSM_PROV(session_kdf)(aead_key, shared, client_xpk, server_xpk);
    naion_memzero(shared, sizeof(shared));
    if (ret != 0) {
        naion_memzero(aead_key, CSM_CORE_AEAD_KEY_BYTES);
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    return NAION_CSM_CONST(OK);
}

/* CLIENT_HELLO = client_session_xpk || client_ed_pk || sig */
int NAION_CSM_SYM(sess_client_hello)(
    NAION_CSM_SYM(sess_client) *client,
    uint8_t out_client_hello[NAION_CSM_CONST(SESS_CLIENT_HELLO_BYTES)]) {
    int ret = NAION_CSM_CONST(ERR_CRYPTO);
    uint8_t sig[CSM_CORE_SIGN_BYTES];

    if (client == NULL || out_client_hello == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (NAION_CSM_PROV(x_keypair)(client->client_session_xpk, client->client_session_xsk) != 0) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    memmove(out_client_hello, client->client_session_xpk, CSM_CORE_X_PK_BYTES);
    memmove(out_client_hello + CSM_CORE_X_PK_BYTES,
            client->ed_public_key, CSM_CORE_ED_PK_BYTES);
    if (NAION_CSM_SYM(internal_sign)(
            client->client_session_xpk, CSM_CORE_X_PK_BYTES,
            client->ed_secret_key, sig) != NAION_CSM_CONST(OK)) {
        goto __ERROR__;
    }
    memmove(out_client_hello + CSM_CORE_X_PK_BYTES + CSM_CORE_ED_PK_BYTES,
            sig, CSM_CORE_SIGN_BYTES);
    client->handshake_complete = 0;
    ret = NAION_CSM_CONST(OK);
    goto __FREE__;

__ERROR__:
    naion_memzero(client->client_session_xsk, sizeof(client->client_session_xsk));
    naion_memzero(client->client_session_xpk, sizeof(client->client_session_xpk));
    naion_memzero(sig, sizeof(sig));
__FREE__:
    return ret;
}

/*
 * SERVER_RESPONSE (m1) =
 *   server_session_xpk || sign(server_session_xpk, server_ed_sk) ||
 *   server_ed_pk || ca_signature
 *
 * Verifies the CLIENT_HELLO signature over client_session_xpk with
 * client_ed_pk first; on failure the server state is left untouched (no session
 * allocation, plan03 section 1.1 step 4 / section 6.1).
 */
int NAION_CSM_SYM(sess_server_handshake)(
    NAION_CSM_SYM(sess_server) *server,
    const uint8_t client_hello[NAION_CSM_CONST(SESS_CLIENT_HELLO_BYTES)],
    uint8_t out_m1[NAION_CSM_CONST(SESS_SERVER_RESPONSE_BYTES)],
    size_t out_cap, size_t *out_len) {
    int ret = NAION_CSM_CONST(ERR_CRYPTO);
    const uint8_t *client_session_xpk;
    const uint8_t *client_ed_pk;
    const uint8_t *client_hello_sig;
    uint8_t sig[CSM_CORE_SIGN_BYTES];

    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (server == NULL || client_hello == NULL || out_m1 == NULL || out_len == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (out_cap < NAION_CSM_CONST(SESS_SERVER_RESPONSE_BYTES)) {
        return NAION_CSM_CONST(ERR_BUFFER_TOO_SMALL);
    }

    client_session_xpk = client_hello;
    client_ed_pk = client_hello + CSM_CORE_X_PK_BYTES;
    client_hello_sig = client_hello + CSM_CORE_X_PK_BYTES + CSM_CORE_ED_PK_BYTES;

    if (naion_is_zero(client_session_xpk, CSM_CORE_X_PK_BYTES)) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (NAION_CSM_SYM(internal_verify)(
            client_hello_sig,
            client_session_xpk, CSM_CORE_X_PK_BYTES,
            client_ed_pk) != NAION_CSM_CONST(OK)) {
        return NAION_CSM_CONST(ERR_VERIFY_FAILED);
    }

    if (NAION_CSM_PROV(x_keypair)(server->server_session_xpk, server->server_session_xsk) != 0) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    if (NAION_CSM_SYM(internal_sign)(
            server->server_session_xpk, CSM_CORE_X_PK_BYTES,
            server->ed_secret_key, sig) != NAION_CSM_CONST(OK)) {
        goto __ERROR__;
    }
    memmove(out_m1, server->server_session_xpk, CSM_CORE_X_PK_BYTES);
    memmove(out_m1 + CSM_CORE_X_PK_BYTES, sig, CSM_CORE_SIGN_BYTES);
    memmove(out_m1 + CSM_CORE_X_PK_BYTES + CSM_CORE_SIGN_BYTES,
            server->ed_public_key, CSM_CORE_ED_PK_BYTES);
#if NAION_CSM_PROV_STATIC_X_SEPARATE
    /* The certificate embedded here is the CA certificate of 6.3: identity
     * public key, static key-exchange public key, CA signature. */
    memmove(out_m1 + CSM_CORE_X_PK_BYTES + CSM_CORE_SIGN_BYTES + CSM_CORE_ED_PK_BYTES,
            server->static_xpk, CSM_CORE_X_PK_BYTES);
#endif
    memmove(out_m1 + CSM_CORE_X_PK_BYTES + CSM_CORE_SIGN_BYTES + CSM_CORE_CLIENT_ID_BYTES,
            server->ca_signature, CSM_CORE_SIGN_BYTES);

    if (NAION_CSM_SYM(sess_derive_aead_key)(server->session_aead_key,
                                            server->server_session_xsk,
                                            client_session_xpk,
                                            client_session_xpk,
                                            server->server_session_xpk) != NAION_CSM_CONST(OK)) {
        goto __ERROR__;
    }
    memmove(server->client_session_xpk, client_session_xpk, CSM_CORE_X_PK_BYTES);
    memmove(server->client_ed_public_key, client_ed_pk, CSM_CORE_ED_PK_BYTES);
    server->handshake_complete = 1;

    *out_len = NAION_CSM_CONST(SESS_SERVER_RESPONSE_BYTES);
    ret = NAION_CSM_CONST(OK);
    goto __FREE__;

__ERROR__:
    naion_memzero(server->server_session_xsk, sizeof(server->server_session_xsk));
    naion_memzero(server->server_session_xpk, sizeof(server->server_session_xpk));
    naion_memzero(server->session_aead_key, sizeof(server->session_aead_key));
__FREE__:
    naion_memzero(sig, sizeof(sig));
    return ret;
}

/*
 * Client verifies the two-level certificate chain:
 *   CA(ca_ed_pk) -> server_ed_pk -> server_session_xpk
 * then derives the matching session AEAD key.
 */
int NAION_CSM_SYM(sess_client_finish)(
    NAION_CSM_SYM(sess_client) *client,
    const uint8_t *m1, size_t m1_len) {
    const uint8_t *server_session_xpk;
    const uint8_t *server_sig;
    const uint8_t *server_ed_pk;
    const uint8_t *ca_sig;

    if (client == NULL || m1 == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (m1_len != NAION_CSM_CONST(SESS_SERVER_RESPONSE_BYTES)) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }

    server_session_xpk = m1;
    server_sig = m1 + CSM_CORE_X_PK_BYTES;
    server_ed_pk = m1 + CSM_CORE_X_PK_BYTES + CSM_CORE_SIGN_BYTES;
    ca_sig = m1 + CSM_CORE_X_PK_BYTES + CSM_CORE_SIGN_BYTES + CSM_CORE_CLIENT_ID_BYTES;

    if (naion_is_zero(server_session_xpk, CSM_CORE_X_PK_BYTES)) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    /* CA -> server_ed_pk (plus the static x pk when the provider transports
     * one; the CA signed both public keys as one message). */
    if (NAION_CSM_SYM(internal_verify)(
            ca_sig,
            server_ed_pk, CSM_CORE_CLIENT_ID_BYTES,
            client->ca_ed_public_key) != NAION_CSM_CONST(OK)) {
        return NAION_CSM_CONST(ERR_VERIFY_FAILED);
    }
    /* server_ed_pk -> server_session_xpk */
    if (NAION_CSM_SYM(internal_verify)(
            server_sig,
            server_session_xpk, CSM_CORE_X_PK_BYTES,
            server_ed_pk) != NAION_CSM_CONST(OK)) {
        return NAION_CSM_CONST(ERR_VERIFY_FAILED);
    }

    if (NAION_CSM_SYM(sess_derive_aead_key)(client->session_aead_key,
                                            client->client_session_xsk,
                                            server_session_xpk,
                                            client->client_session_xpk,
                                            server_session_xpk) != NAION_CSM_CONST(OK)) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    memmove(client->server_session_xpk, server_session_xpk, CSM_CORE_X_PK_BYTES);
    memmove(client->server_ed_public_key, server_ed_pk, CSM_CORE_ED_PK_BYTES);
    client->handshake_complete = 1;
    return NAION_CSM_CONST(OK);
}

size_t NAION_CSM_SYM(sess_client_encrypt_size)(size_t plaintext_len) {
    return (size_t) NAION_CSM_CONST(SESS_PACKET_OVERHEAD) + plaintext_len;
}

size_t NAION_CSM_SYM(sess_client_decrypt_max_plaintext_size)(size_t packet_len) {
    if (packet_len <= (size_t) NAION_CSM_CONST(SESS_PACKET_OVERHEAD)) {
        return 0U;
    }
    return packet_len - (size_t) NAION_CSM_CONST(SESS_PACKET_OVERHEAD);
}

size_t NAION_CSM_SYM(sess_server_encrypt_size)(size_t plaintext_len) {
    return (size_t) NAION_CSM_CONST(SESS_PACKET_OVERHEAD) + plaintext_len;
}

size_t NAION_CSM_SYM(sess_server_decrypt_max_plaintext_size)(size_t packet_len) {
    if (packet_len <= (size_t) NAION_CSM_CONST(SESS_PACKET_OVERHEAD)) {
        return 0U;
    }
    return packet_len - (size_t) NAION_CSM_CONST(SESS_PACKET_OVERHEAD);
}

/* Internal: AEAD-encrypt with the precomputed session key, no DH. */
static int
NAION_CSM_SYM(sess_seal)(const uint8_t *plaintext, size_t plaintext_len,
                         const uint8_t aead_key[CSM_CORE_AEAD_KEY_BYTES],
                         uint8_t *out_nonce_mac_ct) {
    int ret;
    uint8_t nonce[CSM_CORE_NONCE_BYTES];
    unsigned long long mac_len = 0ULL;
    uint8_t *out_mac;
    uint8_t *out_ct;

    ret = NAION_CSM_SYM(internal_randombytes)(nonce, sizeof(nonce));
    if (ret != NAION_CSM_CONST(OK)) {
        return ret;
    }
    memmove(out_nonce_mac_ct, nonce, sizeof(nonce));
    out_mac = out_nonce_mac_ct + CSM_CORE_NONCE_BYTES;
    out_ct = out_nonce_mac_ct + CSM_CORE_NONCE_BYTES + CSM_CORE_MAC_BYTES;
    ret = naion_aead_xchacha20poly1305_ietf_encrypt_detached(
        out_ct, out_mac, &mac_len,
        plaintext, (unsigned long long) plaintext_len,
        NULL, 0ULL, NULL, nonce, aead_key);
    naion_memzero(nonce, sizeof(nonce));
    if (ret != 0 || mac_len != (unsigned long long) CSM_CORE_MAC_BYTES) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    return NAION_CSM_CONST(OK);
}

/* Internal: AEAD-decrypt with the precomputed session key, no DH. */
static int
NAION_CSM_SYM(sess_open)(const uint8_t *nonce_mac_ct, size_t nonce_mac_ct_len,
                         const uint8_t aead_key[CSM_CORE_AEAD_KEY_BYTES],
                         uint8_t *out_plaintext, size_t *out_plaintext_len) {
    int ret;
    const uint8_t *nonce;
    const uint8_t *mac;
    const uint8_t *ct;
    size_t plaintext_len;

    if (nonce_mac_ct_len <= (size_t)(CSM_CORE_NONCE_BYTES + CSM_CORE_MAC_BYTES)) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    plaintext_len = nonce_mac_ct_len - (size_t) CSM_CORE_NONCE_BYTES - (size_t) CSM_CORE_MAC_BYTES;
    nonce = nonce_mac_ct;
    mac = nonce_mac_ct + CSM_CORE_NONCE_BYTES;
    ct = nonce_mac_ct + CSM_CORE_NONCE_BYTES + CSM_CORE_MAC_BYTES;
    ret = naion_aead_xchacha20poly1305_ietf_decrypt_detached(
        out_plaintext, NULL,
        ct, (unsigned long long) plaintext_len,
        mac, NULL, 0ULL, nonce, aead_key);
    if (ret != 0) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    *out_plaintext_len = plaintext_len;
    return NAION_CSM_CONST(OK);
}

int NAION_CSM_SYM(sess_client_encrypt)(
    NAION_CSM_SYM(sess_client) *client,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    uint8_t *sig;
    uint8_t *body;
    size_t body_len;

    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (client == NULL || out == NULL || out_len == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (plaintext == NULL && plaintext_len > 0U) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (plaintext_len == 0U) {
        return NAION_CSM_CONST(ERR_NO_DATA);
    }
    if (!client->handshake_complete) {
        return NAION_CSM_CONST(ERR_STATE);
    }
    if (out_cap < NAION_CSM_SYM(sess_client_encrypt_size)(plaintext_len)) {
        return NAION_CSM_CONST(ERR_BUFFER_TOO_SMALL);
    }

    sig = out;
    body = out + CSM_CORE_SIGN_BYTES;
    body_len = (size_t) CSM_CORE_NONCE_BYTES + (size_t) CSM_CORE_MAC_BYTES + plaintext_len;
    if (NAION_CSM_SYM(sess_seal)(plaintext, plaintext_len, client->session_aead_key, body) != NAION_CSM_CONST(OK)) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    if (NAION_CSM_SYM(internal_sign)(body, body_len, client->ed_secret_key, sig) != NAION_CSM_CONST(OK)) {
        naion_memzero(body, body_len);
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    *out_len = NAION_CSM_SYM(sess_client_encrypt_size)(plaintext_len);
    return NAION_CSM_CONST(OK);
}

int NAION_CSM_SYM(sess_client_decrypt)(
    const NAION_CSM_SYM(sess_client) *client,
    const uint8_t *packet, size_t packet_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    const uint8_t *sig;
    const uint8_t *body;
    size_t body_len;
    size_t plaintext_len = 0U;
    int ret = NAION_CSM_CONST(ERR_CRYPTO);

    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (client == NULL || packet == NULL || out == NULL || out_len == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (!client->handshake_complete) {
        return NAION_CSM_CONST(ERR_STATE);
    }
    if (packet_len <= (size_t) NAION_CSM_CONST(SESS_PACKET_OVERHEAD)) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (out_cap < NAION_CSM_SYM(sess_client_decrypt_max_plaintext_size)(packet_len)) {
        return NAION_CSM_CONST(ERR_BUFFER_TOO_SMALL);
    }

    sig = packet;
    body = packet + CSM_CORE_SIGN_BYTES;
    body_len = packet_len - (size_t) CSM_CORE_SIGN_BYTES;
    /* verify-then-decrypt: cheap reject of forged packets before any AEAD work */
    if (NAION_CSM_SYM(internal_verify)(sig, body, body_len, client->server_ed_public_key) != NAION_CSM_CONST(OK)) {
        return NAION_CSM_CONST(ERR_VERIFY_FAILED);
    }
    ret = NAION_CSM_SYM(sess_open)(body, body_len, client->session_aead_key, out, &plaintext_len);
    if (ret != NAION_CSM_CONST(OK)) {
        return ret;
    }
    *out_len = plaintext_len;
    return NAION_CSM_CONST(OK);
}

int NAION_CSM_SYM(sess_server_encrypt)(
    const NAION_CSM_SYM(sess_server) *server,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    uint8_t *sig;
    uint8_t *body;
    size_t body_len;

    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (server == NULL || out == NULL || out_len == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (plaintext == NULL && plaintext_len > 0U) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (plaintext_len == 0U) {
        return NAION_CSM_CONST(ERR_NO_DATA);
    }
    if (!server->handshake_complete) {
        return NAION_CSM_CONST(ERR_STATE);
    }
    if (out_cap < NAION_CSM_SYM(sess_server_encrypt_size)(plaintext_len)) {
        return NAION_CSM_CONST(ERR_BUFFER_TOO_SMALL);
    }

    sig = out;
    body = out + CSM_CORE_SIGN_BYTES;
    body_len = (size_t) CSM_CORE_NONCE_BYTES + (size_t) CSM_CORE_MAC_BYTES + plaintext_len;
    if (NAION_CSM_SYM(sess_seal)(plaintext, plaintext_len, server->session_aead_key, body) != NAION_CSM_CONST(OK)) {
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    if (NAION_CSM_SYM(internal_sign)(body, body_len, server->ed_secret_key, sig) != NAION_CSM_CONST(OK)) {
        naion_memzero(body, body_len);
        return NAION_CSM_CONST(ERR_CRYPTO);
    }
    *out_len = NAION_CSM_SYM(sess_server_encrypt_size)(plaintext_len);
    return NAION_CSM_CONST(OK);
}

int NAION_CSM_SYM(sess_server_decrypt)(
    NAION_CSM_SYM(sess_server) *server,
    const uint8_t *packet, size_t packet_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    const uint8_t *sig;
    const uint8_t *body;
    size_t body_len;
    size_t plaintext_len = 0U;
    int ret = NAION_CSM_CONST(ERR_CRYPTO);

    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (server == NULL || packet == NULL || out == NULL || out_len == NULL) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (!server->handshake_complete) {
        return NAION_CSM_CONST(ERR_STATE);
    }
    if (packet_len <= (size_t) NAION_CSM_CONST(SESS_PACKET_OVERHEAD)) {
        return NAION_CSM_CONST(ERR_INVALID_ARGUMENT);
    }
    if (out_cap < NAION_CSM_SYM(sess_server_decrypt_max_plaintext_size)(packet_len)) {
        return NAION_CSM_CONST(ERR_BUFFER_TOO_SMALL);
    }

    sig = packet;
    body = packet + CSM_CORE_SIGN_BYTES;
    body_len = packet_len - (size_t) CSM_CORE_SIGN_BYTES;
    if (NAION_CSM_SYM(internal_verify)(sig, body, body_len, server->client_ed_public_key) != NAION_CSM_CONST(OK)) {
        return NAION_CSM_CONST(ERR_VERIFY_FAILED);
    }
    ret = NAION_CSM_SYM(sess_open)(body, body_len, server->session_aead_key, out, &plaintext_len);
    if (ret != NAION_CSM_CONST(OK)) {
        return ret;
    }
    *out_len = plaintext_len;
    return NAION_CSM_CONST(OK);
}

#endif /* NAION_CSM_LEVEL >= 5 */

#undef CSM_CORE_SEED_BYTES
#undef CSM_CORE_ED_PK_BYTES
#undef CSM_CORE_ED_SK_BYTES
#undef CSM_CORE_SIGN_BYTES
#undef CSM_CORE_X_PK_BYTES
#undef CSM_CORE_X_SK_BYTES
#undef CSM_CORE_NONCE_BYTES
#undef CSM_CORE_MAC_BYTES
#undef CSM_CORE_AEAD_KEY_BYTES
#undef CSM_CORE_CLIENT_ID_BYTES
