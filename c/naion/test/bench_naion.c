/*
 * bench_naion.c - permanent micro-benchmark: naion (Ed25519/X25519) against
 * naion448 (Ed448/X448) and naionmix (Ed448/X25519).  It calls the public
 * API only.  The RNG provider is a fixed PRNG, so all variants pay the same
 * cost for random numbers.
 *
 * Each row auto-calibrates to about 0.4 s and prints the average time.
 * Build target: naion_bench (see c/CMakeLists.txt).
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#define NAION_IMPLEMENTATION
#define NAION448_IMPLEMENTATION
#define NAIONMIX_IMPLEMENTATION
#define CCL_IMPLEMENTATION
#include "../../ccl.h"

static uint64_t prng_state = 0x9E3779B97F4A7C15ULL;

static void bench_random(void *buf, size_t size) {
    uint8_t *p = (uint8_t *) buf;
    size_t i;
    for (i = 0; i < size; i++) {
        uint64_t x = prng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        prng_state = x;
        p[i] = (uint8_t) (x * 0x2545F4914F6CDD1DULL);
    }
}

#ifdef _WIN32
static double now_us(void) {
    static LARGE_INTEGER freq;
    LARGE_INTEGER counter;
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    QueryPerformanceCounter(&counter);
    return (double) counter.QuadPart * 1000000.0 / (double) freq.QuadPart;
}
#else
static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double) ts.tv_sec * 1000000.0 + (double) ts.tv_nsec / 1000.0;
}
#endif

typedef int (*op_fn)(void);

/* Runs one operation for about 0.4 s and prints the average time. */
static void run(const char *label, op_fn fn) {
    unsigned n, i, ok = 0;
    double t0, t1, single;

    fn();
    t0 = now_us();
    fn();
    t1 = now_us();
    single = (t1 - t0) > 1.0 ? (t1 - t0) : 1.0;
    n = (unsigned) (400000.0 / single);
    if (n < 3) {
        n = 3;
    }
    if (n > 200000) {
        n = 200000;
    }
    t0 = now_us();
    for (i = 0; i < n; i++) {
        ok += (unsigned) (fn() == 0);
    }
    t1 = now_us();
    printf("%-26s %12.1f us   (n=%u, ok=%u)\n", label, (t1 - t0) / n, n, ok);
}

/* ---- keys ---- */
static uint8_t seed_c[32], seed_s[32];
static uint8_t msg[64];

static unsigned char pk19[32], sk19[64], sig19[64], xsk19[32], xpk19[32];
static unsigned char pk19s[32], sk19s[64];
static unsigned char eph_sk19[32], eph_pk19[32], shared19[32];

static naion448_keypair kp448, kp448s;
static uint8_t sig448[114], xsk448[56], xpk448[56];
static uint8_t eph_sk448[56], eph_pk448[56], shared448[56];

static naion_csm_client cli19;
static naion_csm_server srv19;
static naion448_csm_client cli448;
static naion448_csm_server srv448;
static naionmix_csm_client climix;
static naionmix_csm_server srvmix;
static uint8_t pkt[2048], buf[2048];
static size_t len, plen;

static int op_shared_19(void) { return naion_scalarmult_curve25519(shared19, eph_sk19, xpk19); }
static int op_shared_448(void) { return naion448_x448(shared448, eph_sk448, xpk448); }
static int op_eph_19(void) { return naion_box_keypair(eph_pk19, eph_sk19); }
static int op_eph_448(void) { return naion448_x448_keypair(eph_pk448, eph_sk448); }
static int op_pk2x_19(void) { return naion_sign_ed25519_pk_to_curve25519(xpk19, pk19); }
static int op_pk2x_448(void) { return naion448_sign_pk_to_x448(xpk448, kp448.public_key); }
static int op_sign_19(void) {
    return naion_sign_ed25519_detached(sig19, NULL, msg, sizeof(msg), sk19);
}
static int op_sign_448(void) { return naion448_sign(sig448, &kp448, msg, sizeof(msg)); }
static int op_verify_19(void) {
    return naion_sign_ed25519_verify_detached(sig19, msg, sizeof(msg), pk19);
}
static int op_verify_448(void) { return naion448_sign_verify(sig448, kp448.public_key, msg, sizeof(msg)); }

static int op_csm_c2s_19(void) {
    if (naion_csm_client_encrypt(&cli19, msg, sizeof(msg), pkt, sizeof(pkt), &len) != 0) return 1;
    return naion_csm_server_decrypt(&srv19, pkt, len, buf, sizeof(buf), &plen);
}
static int op_csm_c2s_448(void) {
    if (naion448_csm_client_encrypt(&cli448, msg, sizeof(msg), pkt, sizeof(pkt), &len) != 0) return 1;
    return naion448_csm_server_decrypt(&srv448, pkt, len, buf, sizeof(buf), &plen);
}
static int op_csm_s2c_19(void) {
    if (naion_csm_server_encrypt(&srv19, msg, sizeof(msg), pkt, sizeof(pkt), &len) != 0) return 1;
    return naion_csm_client_decrypt(&cli19, pkt, len, buf, sizeof(buf), &plen);
}
static int op_csm_s2c_448(void) {
    if (naion448_csm_server_encrypt(&srv448, msg, sizeof(msg), pkt, sizeof(pkt), &len) != 0) return 1;
    return naion448_csm_client_decrypt(&cli448, pkt, len, buf, sizeof(buf), &plen);
}
static int op_csm_c2s_mix(void) {
    if (naionmix_csm_client_encrypt(&climix, msg, sizeof(msg), pkt, sizeof(pkt), &len) != 0) return 1;
    return naionmix_csm_server_decrypt(&srvmix, pkt, len, buf, sizeof(buf), &plen);
}
static int op_csm_s2c_mix(void) {
    if (naionmix_csm_server_encrypt(&srvmix, msg, sizeof(msg), pkt, sizeof(pkt), &len) != 0) return 1;
    return naionmix_csm_client_decrypt(&climix, pkt, len, buf, sizeof(buf), &plen);
}

int main(void) {
    size_t i;
    int rc;

    for (i = 0; i < sizeof(seed_c); i++) {
        seed_c[i] = (uint8_t) (0x11U + i);
        seed_s[i] = (uint8_t) (0x22U + i);
        msg[i] = (uint8_t) i;
    }
    naion_set_random_provider(bench_random);

    rc = naion_sign_ed25519_seed_keypair(pk19, sk19, seed_c);
    rc |= naion_sign_ed25519_sk_to_curve25519(xsk19, sk19);
    rc |= naion_sign_ed25519_pk_to_curve25519(xpk19, pk19);
    rc |= naion_box_keypair(eph_pk19, eph_sk19);
    rc |= naion_sign_ed25519_detached(sig19, NULL, msg, sizeof(msg), sk19);

    rc |= naion448_sign_keypair(&kp448, seed_c);
    rc |= naion448_sign_sk_to_x448(xsk448, kp448.secret_key);
    rc |= naion448_sign_pk_to_x448(xpk448, kp448.public_key);
    rc |= naion448_x448_keypair(eph_pk448, eph_sk448);
    rc |= naion448_sign(sig448, &kp448, msg, sizeof(msg));

    rc |= naion_sign_ed25519_seed_keypair(pk19s, sk19s, seed_s);
    rc |= naion448_sign_keypair(&kp448s, seed_s);
    rc |= naion_csm_client_create(&cli19, seed_c, pk19s);
    rc |= naion_csm_server_create(&srv19, seed_s);
    rc |= naion448_csm_client_create(&cli448, seed_c, kp448s.public_key);
    rc |= naion448_csm_server_create(&srv448, seed_s);
    rc |= naionmix_csm_server_create(&srvmix, seed_s);
    if (rc == 0) {
        rc = naionmix_csm_client_create(&climix, seed_c, srvmix.ed_public_key,
                                        srvmix.static_xpk);
    }
    if (rc != 0) {
        printf("setup failed: %d\n", rc);
        return 1;
    }
    /* The server learns the client key from the first packet. */
    if (op_csm_c2s_19() != 0 || op_csm_c2s_448() != 0 || op_csm_c2s_mix() != 0) {
        printf("warm-up packet failed\n");
        return 1;
    }

    printf("pointer size: %u bits\n", (unsigned) (sizeof(void *) * 8));
    run("X25519 shared", op_shared_19);
    run("X448   shared", op_shared_448);
    run("X25519 eph keypair", op_eph_19);
    run("X448   eph keypair", op_eph_448);
    run("Ed25519 pk->x25519", op_pk2x_19);
    run("Ed448  pk->x448", op_pk2x_448);
    run("Ed25519 sign", op_sign_19);
    run("Ed448  sign", op_sign_448);
    run("Ed25519 verify", op_verify_19);
    run("Ed448  verify", op_verify_448);
    run("CSM c2s 19 (enc+dec)", op_csm_c2s_19);
    run("CSM c2s 448 (enc+dec)", op_csm_c2s_448);
    run("CSM c2s mix (enc+dec)", op_csm_c2s_mix);
    run("CSM s2c 19 (enc+dec)", op_csm_s2c_19);
    run("CSM s2c 448 (enc+dec)", op_csm_s2c_448);
    run("CSM s2c mix (enc+dec)", op_csm_s2c_mix);
    return 0;
}
