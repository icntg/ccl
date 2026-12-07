/*
 * ccl, the C layer: libraries that are headers, and one entry.
 *
 * A program includes this header, or the header of one library, and compiles ccl.c, which is the
 * only translation unit that defines CCL_IMPLEMENTATION. naion.h has its own switch,
 * NAION_IMPLEMENTATION, which ccl.c defines as well.
 *
 * The functions return int32_t: CCL_OK when they succeed, a positive value that each header
 * defines when the input is at fault, and a negative CCL_ERROR_* value when the caller or the
 * system is at fault. The output parameters come before the input parameters.
 *
 *   macro.h     the macros and the result codes
 *   buffer.h    a byte buffer that grows on its own
 *   codec.h     hex and base64
 *   sha256.h    SHA-256
 *   hmac.h      HMAC-SHA256
 *   rc4.h       the RC4 stream
 *   crypto.h    the crypto block: a signed and encrypted packet on top of them
 *   vendor/log.h     the log of rxi (third party, MIT)
 *   vendor/cjson.h   cJSON (third party, MIT)
 *   naion/naion.h  naion: the CSM protocol and its primitives
 *   naion/naion448.h  naion448: the curve448 (Ed448/X448) variant of naion
 *   naion/naionmix.h  naionmix: the hybrid variant (Ed448 identity + X25519 key exchange)
 */
#ifndef CCL_H_BRAVERY_FORTUNE_HERBAL_DYNAMITE_SUNSHINE_MAGNIFICENT_JOURNEY
#define CCL_H_BRAVERY_FORTUNE_HERBAL_DYNAMITE_SUNSHINE_MAGNIFICENT_JOURNEY

#include "macro.h"
#include "buffer.h"
#include "codec.h"
#include "sha256.h"
#include "hmac.h"
#include "rc4.h"
#include "crypto.h"
#include "vendor/log.h"

/* cJSON is part of a static library here, or of the program that includes it: its symbols stay internal. */
#if !defined(CJSON_EXPORT_SYMBOLS) && !defined(CJSON_IMPORT_SYMBOLS)
#define CJSON_HIDE_SYMBOLS
#endif
#include "vendor/cjson.h"

#include "naion/naion.h"
#include "naion/naion448.h"
#include "naion/naionmix.h"

#endif //CCL_H_BRAVERY_FORTUNE_HERBAL_DYNAMITE_SUNSHINE_MAGNIFICENT_JOURNEY
