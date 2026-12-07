# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

**Naion** (钠离子) is a simplified, standalone reimplementation of libsodium's core cryptographic APIs. It is a single-header, STB-style C library with zero external dependencies — all primitives are implemented portably within the header.

**CSM** (Client-Server Model) is a secure messaging layer built on naion, providing identity-bound, encrypted, signed packets for client/server communication over UDP (max 1024-byte datagrams). CSM and its CA-handshake variant (CSM-CA) now live **inside** `naion.h` as Layer 3 and Layer 4.

This directory is `c/naion` of the `icntg/ccl` repository, its C layer. The C++ headers over naion are `cpp/naion` of the same repository; the Go implementation is the `naion` module of the `icntg/cgl` repository, and the Python implementation is the `naion` directory of the `icntg/cpl` repository.

## Build & Usage

There is no build system. The library follows the STB single-header pattern:

```c
// In exactly one .c file:
#define NAION_IMPLEMENTATION
#include "naion.h"
```

All other translation units simply `#include "naion.h"` without the `#define`.

Compile with any C99 or C++ compiler. No special flags are required. In the ccl repository, `c/ccl.c` is the
translation unit that defines `NAION_IMPLEMENTATION`; it also defines the implementations of the other headers
of the C layer. A program that uses naion on its own defines `NAION_IMPLEMENTATION` in one of its own
translation units, as in the example above.

The legacy `csm.h`/`csm.c` have been **removed** — their functionality was merged into `naion.h`. Code that used CSM should switch from `csm_*` symbols to `naion_csm_*` and `#include "naion.h"`.

## Five-layer, tailorable architecture

Naion is organised into five progressively-built layers plus an optional XSalsa20 family. Layers are controlled by macros that must be defined **before** `#include "naion.h"`; all default to ON, and any upper layer implicitly enables everything it depends on.

```
Layer 1 (NAION_LAYER_SYMM)     — XChaCha20 stream + BLAKE2b hash + RNG
    ↓ depends on
Layer 2 (NAION_LAYER_AEAD)     — XChaCha20-Poly1305 AEAD-IETF + secretbox
                                  + box symmetric core (*_easy_afternm)
    ↓ depends on
Layer 3 (NAION_LAYER_CSM)      — X25519/KX + asymmetric box + Ed25519 + CSM
    ↓ depends on
Layer 4 (NAION_LAYER_CSM_CA)   — CSM + CA-certificate handshake
    ↓ depends on
Layer 5 (NAION_LAYER_CSM_SESSION) — CSM with ephemeral-ephemeral session DH
                                     (full forward secrecy per session)
```

Independent of the layers:

```
NAION_XSALSA20 (default 0)     — Salsa20 core + XSalsa20 secretbox/box
                                  + runtime gUseXChaCha20 dispatch
```

Build matrix (each compiles standalone):

| Config | Flags |
|---|---|
| Layer 1 only | `-DNAION_LAYER_AEAD=0 -DNAION_LAYER_CSM=0 -DNAION_LAYER_CSM_CA=0 -DNAION_LAYER_CSM_SESSION=0` |
| Layer 1+2 | `-DNAION_LAYER_CSM=0 -DNAION_LAYER_CSM_CA=0 -DNAION_LAYER_CSM_SESSION=0` |
| Layer 1-3 | `-DNAION_LAYER_CSM_CA=0 -DNAION_LAYER_CSM_SESSION=0` |
| Layer 1-4 | `-DNAION_LAYER_CSM_SESSION=0` |
| Layer 1-5 (default) | *(none)* |
| Layer 1-5 + XSalsa20 | `-DNAION_XSALSA20=1` |

**XSalsa20 default change:** XSalsa20/Salsa20 is no longer compiled by default (`NAION_XSALSA20=0`). The generic `naion_box_*` dispatch family then delegates directly to the XChaCha20 variants with no runtime overhead, and `gUseXChaCha20` collapses to a compile-time constant 1. Request XSalsa20 explicitly with `-DNAION_XSALSA20=1` when interop with the XSalsa20 wire format is required.

### Module map

| Module | API Prefix | Layer |
|---|---|---|
| BLAKE2b | `naion_generichash_*` | L1 |
| XChaCha20 stream | `naion_stream_xchacha20_*` | L1 |
| Randomness | `naion_set/get_random_provider`, `naion_init` | L1 |
| XChaCha20-Poly1305 IETF | `naion_aead_xchacha20poly1305_ietf_*` | L2 |
| secretbox (XChaCha20) | `naion_secretbox_xchacha20poly1305_*` | L2 |
| Box symmetric core | `naion_box_curve25519xchacha20poly1305_*_afternm` | L2 |
| X25519 / KX | `naion_scalarmult_*`, `naion_kx_*` | L3 |
| Box (asymmetric) | `naion_box_curve25519xchacha20poly1305_*` (keypair/beforenm/easy/seal), `naion_box_*` | L3 |
| Ed25519 | `naion_sign_ed25519_*` | L3 |
| CSM | `naion_csm_*` | L3 |
| CSM-CA | `naion_csm_ca_*` | L4 |
| CSM-SESSION | `naion_csm_sess_*` | L5 |
| XSalsa20 (optional) | `naion_secretbox_xsalsa20poly1305_*`, `naion_box_curve25519xsalsa20poly1305_*` | NAION_XSALSA20 |

naion448 (`naion448.h`) is the curve448 variant of naion: Ed448/X448/SHAKE256 primitives plus the same CSM/CA/SESSION layers (`naion448_csm_*`, `naion448_csm_ca_*`, `naion448_csm_sess_*`).

**Shared CSM engine:** the CSM/CA/SESSION implementations are **not** duplicated. They live in `csm_core.h`, a prefix-macro engine that both `naion.h` (curve25519) and `naion448.h` (curve448) instantiate with their own primitives and KDF labels. A protocol-level change belongs in `csm_core.h`, so both variants get it at the same time; see PROTOCOL.md → "curve448 变体" for the variant's sizes, KDFs and test vectors.

**Key note on the box split:** the `*_easy_afternm` / `*_open_easy_afternm` entry points are pure symmetric AEAD (precomputed key + nonce, no Curve25519). secretbox delegates to them, so they live at Layer 2. The asymmetric box wrappers (`keypair`, `beforenm`, `easy`, `seal`) add X25519 key agreement and live at Layer 3.

**Key conversion:** `naion_sign_ed25519_pk_to_curve25519` and `naion_sign_ed25519_sk_to_curve25519` convert Ed25519 keys to X25519 keys — critical for protocols that use Ed25519 for identity but X25519 for key exchange (CSM does exactly this).

**Randomness:** Callers may plug in a custom RNG via `naion_set_random_provider()`. The built-in fallback uses `CryptGenRandom` on Windows, `getrandom()` on Linux, `arc4random_buf()` on macOS and the BSDs, and `/dev/urandom` on other POSIX.

**Optional libsodium compat:** Defining `NAION_ENABLE_SODIUM_COMPAT_NAMES` before include creates `#define` aliases (`sodium_init` → `naion_init`, etc.). Disabled by default to avoid symbol collisions.

## CSM — client/server secure messaging

CSM is now part of `naion.h` (Layer 3). See `PROTOCOL.md` for the full specification.

**Packet layout:** the nonce mode decides whether the packet carries a nonce field.
```
random mode : signature(64) | session_x25519_public_key(32) | nonce(24) | mac(16) | ciphertext   (136 bytes)
derived mode: signature(64) | session_x25519_public_key(32) | mac(16) | ciphertext                 (112 bytes)
```
Max UDP datagram: 1024 bytes.

**Directional asymmetry:**
- Client → Server plaintext: `client_ed25519_public_key(32) || application_payload` (max payload: 856 bytes in random mode, 880 bytes in derived mode)
- Server → Client plaintext: `application_payload` only (max payload: 888 bytes in random mode, 912 bytes in derived mode)

**Nonce mode** (the `nonce_mode` argument, see PROTOCOL.md):
- `NAION_CSM_NONCE_DERIVED` (0, the default): the nonce is derived from the X25519 shared secret of the packet and it is not transmitted. `nonce = HChaCha20(shared, "naion.csm.nonce.")[0..23]`. The AEAD key stays `HChaCha20(shared, 0^16)`. Every packet uses a fresh one-time X25519 key pair, so the nonce never repeats.
- `NAION_CSM_NONCE_RANDOM` (1): 24 random bytes, transmitted in the packet (the original behaviour).
- The sender and the receiver must agree on the mode out of band. A mismatch makes the AEAD verification fail.
- The `naion_csm_*_ex()` functions take the mode. The functions without `_ex` keep their signature and use the derived mode.
- CSM-SESSION (`naion_csm_sess_*`) has a fixed session key. It always uses random nonces and has no nonce mode.

The server learns the client's public key from the first successfully decrypted packet — no pre-sharing of client keys.

**Crypto flow:** Ed25519 detached signatures for authentication, X25519 ephemeral-static DH for key agreement, HChaCha20 for key derivation, XChaCha20-Poly1305-IETF for AEAD encryption (with the session X25519 public key as AAD).

**API prefix:** `naion_csm_*` (renamed from the former `csm_*`).

**Error codes:** `NAION_CSM_OK` (0), negative values for `NAION_CSM_ERR_INVALID_ARGUMENT`, `NAION_CSM_ERR_BUFFER_TOO_SMALL`, `NAION_CSM_ERR_CRYPTO`, `NAION_CSM_ERR_VERIFY_FAILED`, `NAION_CSM_ERR_STATE`, `NAION_CSM_ERR_RANDOM_PROVIDER`, `NAION_CSM_ERR_NO_DATA`.

**Heap allocation:** CSM encrypt/decrypt `malloc` a small scratch buffer. These functions use a unified `goto` cleanup pattern (`__ERROR__` zeroes sensitive material on failure, `__FREE__` releases every resource) with a single return statement per function.

## CSM-CA — CA-certificate handshake (Layer 4)

When the client cannot be preloaded with the server's public key, it carries only a built-in CA public key. The server presents a 96-byte certificate `server_ed_pk(32) || ca_signature(64)`; the client verifies the signature against the CA key, stores the server key, then communicates using the Layer 3 CSM packet format. See `PROTOCOL.md` → "CA 握手".

API prefix: `naion_csm_ca_*`.

## CSM-SESSION — ephemeral session handshake (Layer 5)

`naion_csm_sess_*` upgrades the CA handshake with ephemeral-ephemeral X25519: the client sends a hello that carries its identity key, an ephemeral X25519 key and a signature; the server responds with its CA-signed certificate plus its own ephemeral key and signature; both sides then derive a fixed `session_aead_key` from the ephemeral shared secret (key-confirmed, full forward secrecy per session). Every session packet carries a detached signature over its body: `signature(64) | nonce(24) | mac(16) | ciphertext` — 104 bytes overhead (see the layout comment in `csm_core.h`). SESSION always uses random nonces; the nonce mode does not apply.

API prefix: `naion_csm_sess_*`. Sizes: client hello 128 bytes, server response 192 bytes, max session payload 920 bytes.

## naion448 — the curve448 variant

`naion448.h` is a standalone single-header library in the same STB style (`NAION448_IMPLEMENTATION` in exactly one translation unit). It provides Ed448 signing (RFC 8032, no context), X448 key agreement (RFC 7748), SHAKE256 (FIPS 202) and the Ed448↔X448 key conversions, then feeds them into the shared `csm_core.h` engine to provide `naion448_csm_*`, `naion448_csm_ca_*` and `naion448_csm_sess_*` with identical semantics but different sizes (packet overhead 186/210 bytes, CA certificate 171 bytes, session handshake 227/341 bytes). See PROTOCOL.md → "curve448 变体". The curve448 KDFs use SHAKE256 instead of HChaCha20 because X448 shared secrets are 56 bytes.

The Go and Python implementations do not cover naion448 yet. Until they are synchronized, naion448 cannot be used on nodes that must interoperate with them.

## naionmix — the hybrid variant

`naionmix.h` is the hybrid variant: identity signatures on Ed448, key exchange on X25519 ("mix" = two roles on two curves, not M3's parallel use). It reuses naion448's Ed448/SHAKE256 and naion's X25519 through the public APIs, so it must be included after both. The static X25519 key pair is derived from the identity seed (`static_xsk = SHAKE256("naionmix.csm.key" || seed)[0..32)`), and its public half travels next to the identity public key: an extra `naionmix_csm_client_create` parameter, part of the c2s plaintext prefix (89 bytes), and part of the CA certificate (203 bytes; the CA signs both public keys). The packet KDF ("naionmix.csm.kdf") and session KDF ("naionmix.sess.kdf") are SHAKE256 with their own labels. The engine is `csm_core.h` with `NAION_CSM_PROV_STATIC_X_SEPARATE = 1`; naion and naion448 never define that switch. Sizes: packet overhead 162/186, CA certificate 203, session handshake 203/349, session per-packet 154. See PROTOCOL.md → "混合变体（naionmix）" (test vectors included). The Go and Python implementations do not cover naionmix yet.

### Implementation Internals

All cryptographic primitives in naion.h are **portable C** (no assembly, no SIMD intrinsics):
- **BLAKE2b**: Reference implementation from RFC 7693
- **SHA-512**: Minimal implementation used only for Ed25519 → X25519 secret key conversion
- **X25519**: Based on TweetNaCl primitives (field arithmetic over Curve25519)
- **Ed25519**: Deterministic, using TweetNaCl-style formulas (ref10)
- **ChaCha20 / HChaCha20 / XChaCha20**: Standard implementation
- **Salsa20 / HSalsa20 / XSalsa20**: Built only when `NAION_XSALSA20=1`
- **Poly1305**: Standard implementation, combined with ChaCha20 for AEAD

Internal helpers use `_naion_` / `naion_csm_internal_` prefixes and are `static` — they do not leak into the linkable symbol table.

`naion448.h` ports its private-key operations from **libdecaf** (Cryptography Research, MIT licence) with 32-bit limbs (`ARCH_WORD_BITS = 32`): the p448 field (Karatsuba over 16×28-bit limbs), the group-order scalar arithmetic (Montgomery form), the twisted-Edwards point operations, the precomputed comb/wNAF base tables, the 4-isogeny to Curve448 and the Montgomery ladder. The port keeps the upstream constant-time structure (branch-free selects, constant-index table lookups); it removes the general decaf/Elligator/hash-to-curve interfaces that CSM does not need. Internal helpers use the `n448_` prefix.

## Cross-Language Consistency

The CSM protocol has implementations in three languages that must remain compatible:
- `naion.h` (C — this repo)
- the `naion` directory of the `icntg/cpl` repository (Python)
- the `naion` module of the `icntg/cgl` repository (Go)

All three must maintain identical packet layout, nonce mode semantics and nonce derivation, AEAD associated data, detached signature coverage, and UDP size budget. All three must reproduce the test vectors in PROTOCOL.md. Changes to the protocol must be reflected across all implementations.

## Platform Support

- **Windows**: CryptGenRandom for entropy, `<windows.h>` + `<wincrypt.h>`
- **Linux**: `getrandom()` from `<sys/random.h>`, then `/dev/urandom` as a fallback
- **macOS / BSDs**: `arc4random_buf()` (`<stdlib.h>`). The `__has_include(<sys/random.h>)` probe is skipped on Apple, because the macOS 26 SDK ships the header without the `getrandom()` symbol. No platform shim is needed.
- **Other POSIX**: `/dev/urandom` fallback (`<unistd.h>`, `<fcntl.h>`)
- Runtime CPU feature detection is not used — all primitives are portable C

## Key Design Decisions

1. **Five trimmable layers.** Upper layers force their prerequisites on; the library can be built at any layer boundary, defaulting to all five.
2. **XSalsa20 off by default.** `NAION_XSALSA20` defaults to 0; the generic `naion_box_*` dispatch then compiles to direct XChaCha20 delegation. Enable XSalsa20 only for libsodium XSalsa20 wire-format interop.
3. **Unified cleanup in CSM.** CSM's heap-using functions follow a single `__ERROR__`/`__FREE__` `goto` pattern so every exit path zeroes secrets then frees.
4. **Deterministic Ed25519.** No random nonces in signing — seed-derived keys produce deterministic signatures (compatible with RFC 8032 deterministic mode).
5. **Fixed UDP budget.** The 1024-byte limit is a protocol constant, not configurable. Payloads exceeding the directional max must be handled at a higher layer.
6. **CSM has no replay protection, timestamps, or versioning.** These are explicitly out of scope and belong in the application payload layer above CSM.
