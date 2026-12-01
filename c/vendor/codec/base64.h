#ifdef __cplusplus
extern "C" {
#endif

#ifndef GALAXY_BASE64_SM73KBJEBYOQH6NIJC7OIWPF_H
#define GALAXY_BASE64_SM73KBJEBYOQH6NIJC7OIWPF_H

#include <stddef.h>
#include <stdint.h>

#define BASE64_ENC_TABLE "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
#define HEX_CHARS "0123456789abcdef"

/* Base64: the alphabet and the padding of the text, as flags of Codec$$$Base64Encode / Codec$$$Base64Decode. */
#define CODEC_BASE64_URL     0x01u /* '-' and '_' instead of '+' and '/' */
#define CODEC_BASE64_NO_PAD  0x02u /* no '=' padding */
#define CODEC_BASE64_STRICT  0x04u /* decoding accepts the canonical text of a byte string only */

/* Number of characters of the base64 text of len bytes, without the terminator. */
int32_t Codec$$$Base64EncodedSize(size_t len, uint32_t flags);

/* Encodes len bytes into out, which must hold Codec$$$Base64EncodedSize(len, flags) + 1 characters:
 * the text and a terminating '\0'. */
int32_t Codec$$$Base64Encode(const void *in, size_t len, char *out, uint32_t flags);

/* Decodes inSize characters into out, which must hold at least inSize / 4 * 3 bytes; *outSize receives
 * the number of bytes. A padded text is a whole number of groups, and no group is a single symbol.
 * Returns EADDRNOTAVAIL for a null argument, EINVAL for a length or a padding that no encoded text has,
 * EBADMSG for a character outside the alphabet or (with CODEC_BASE64_STRICT) for text that is not the
 * canonical text of a byte string, and ERANGE when out is too small. *errorPos receives the index of the
 * offending character, or inSize when there is none. errorPos may be NULL. */
int32_t Codec$$$Base64Decode(const char *in, size_t inSize, void *out, size_t outCapacity,
                             size_t *outSize, uint32_t flags, size_t *errorPos);

/* The base64 of the C layer: the url alphabet with '=' padding. out must hold 4 * ((len + 2) / 3) + 1 characters. */
int32_t Codec$$$UrlSafeBase64Encode(const void *in, size_t len, char *out);

// Returns the size of the output in *outSize; out must hold inSize / 4 * 3 bytes, where inSize is strlen(in).
// Returns -1 when the length of in is not a multiple of four and -2 for a character outside the alphabet.
// While decoding, *endPtr receives the position reached; it is NULL when the function returns.
int32_t Codec$$$UrlSafeBase64Decode(const char *in, void *out, size_t *outSize, char **endPtr);

/* hex: 2 * len characters and a terminating '\0'. out must hold 2 * len + 1 characters. */
int32_t Codec$$$Base16Encode(const void *in, size_t len, char *out);

// As Codec$$$Base16Encode, with the digits A-F when upper is not zero.
int32_t Codec$$$HexEncode(const void *in, size_t len, char *out, int32_t upper);

// Decodes the 2 * n characters of in into n bytes. Both cases of the letters are accepted.
// Returns EADDRNOTAVAIL, EINVAL (odd length) or EBADMSG (a character that is not a hex digit).
// *errorPos receives the index of that character; it may be NULL.
int32_t Codec$$$HexDecode(const char *in, size_t len, void *out, size_t *errorPos);

#endif //GALAXY_BASE64_H

#ifdef __cplusplus
}
#endif
